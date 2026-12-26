#include "DWARF.h"
#include "Compress.h"
#include "MarkLive.h"
#include <algorithm>
#include <cinttypes>
#include <cstdarg>
#include <tuple>

using namespace yauld;
using namespace yauld::dwarf;

string dwarf::format(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(nullptr, 0, fmt, ap);
  va_end(ap);
  string s(n, '\0');
  va_start(ap, fmt);
  vsnprintf(s.data(), n + 1, fmt, ap);
  va_end(ap);
  return s;
}

string DataError::message() const {
  switch (kind) {
  case None:
    return "";
  case UnexpectedEnd:
    return format("unexpected end of data at offset 0x%zx while reading [0x%" PRIx64 ", 0x%" PRIx64 ")", size_t(a), b,
                  c);
  case BeyondEnd:
    return format("offset 0x%" PRIx64 " is beyond the end of data at 0x%zx", a, size_t(b));
  case NoNullTerminator:
    return format("no null terminated string at offset 0x%" PRIx64, a);
  case BadLEB128:
    return format("unable to decode LEB128 at offset 0x%8.8" PRIx64 ": %s", a, s);
  case ReservedLength:
    return format("unsupported reserved unit length of value 0x%8.8" PRIx64, a);
  }
  return "";
}

string_view DataExtractor::getCStrRef(u64 *off, DataError *err) const {
  if (err && *err)
    return string_view();
  u64 start = *off;
  size_t pos = Data.find('\0', start);
  if (pos != string_view::npos) {
    *off = pos + 1;
    return string_view(Data.data() + start, pos - start);
  }
  if (err)
    *err = {DataError::NoNullTerminator, start};
  return string_view();
}

string_view DataExtractor::getBytes(u64 *off, u64 length, DataError *err) const {
  if ((err && *err) || !prepareRead(*off, length, err))
    return string_view();
  string_view result = Data.substr(*off, length);
  *off += length;
  return result;
}

// DWARFObject
DWARFObject::DWARFObject(Ctx &ctx, const ObjFile &file) : ctx(ctx), file(file) {
  for (u32 i = 1; i < file.numShdrs; ++i) {
    const Sec &s = file.secs[file.secIdx[i]];
    if (file.secIdx[i] < firstSec || file.stateOf(&s) & Discarded)
      continue;
    string_view name = file.shstrtab + file.shdrs[i].name, data((const char *)file.data + s.off, file.shdrs[i].size);
    if (file.shdrs[i].flags & SHF_COMPRESSED && name.starts_with(".debug_")) {
      u64 size = decompressedSize(file, i);
      u8 *out = alloc<u8>(size);
      data = decompress(file, i, out) ? string_view() : string_view((const char *)out, size);
    }
    if (name == ".debug_abbrev")
      abbrevSection = data;
    else if (name == ".debug_str")
      strSection = data;
    else if (name == ".debug_line_str")
      lineStrSection = data;
    else if (name == ".debug_line")
      lineSection = {data, &s};
    else if (name == ".debug_str_offsets")
      strOffsetsSection = {data, &s};
    else if (name == ".debug_addr")
      addrSection = {data, &s};
    else if (name == ".debug_ranges")
      rangesSection = {data, &s};
    else if (name == ".debug_rnglists")
      rnglistsSection = {data, &s};
    else if (name == ".debug_gnu_pubnames")
      gnuPubnamesSection = {data, &s};
    else if (name == ".debug_gnu_pubtypes")
      gnuPubtypesSection = {data, &s};
    else if (name == ".debug_names")
      namesSection = {data, &s};
    else if (name == ".debug_info" && !(file.shdrs[i].flags & SHF_GROUP))
      infoSection = {data, &s};
  }
}

bool DWARFObject::find(const DWARFSection &sec, u64 pos, RelocAddrEntry &out) const {
  const Rela *begin = file.rels(sec.sec), *end = begin + sec.sec->numRel;
  const Rela *r = std::partition_point(begin, end, [=](const Rela &r) { return r.offset < pos; });
  if (r == end || r->offset != pos || r->sym >= file.numSyms)
    return false;
  const ElfSym &sym = file.syms[r->sym];
  out.SectionIndex = file.headerOf(sym);
  // The definition of a global symbol may be in another file.
  u64 value = sym.value;
  if (r->sym >= file.firstGlobal) {
    u32 id = file.symId[r->sym - file.firstGlobal];
    value = kindOf(ctx, id) == KDefined && ctx.symDef[id].file ? elfSym(ctx, id).value : 0;
  } else if (sym.shndx == SHN_UNDEF)
    value = 0;
  out.Value = value + r->addend;
  return true;
}

// DWARFDataExtractor

u64 DWARFDataExtractor::getRelocatedValue(u32 size, u64 *off, u64 *sectionIndex, DataError *err) const {
  if (sectionIndex)
    *sectionIndex = UndefSection;
  if (!Section)
    return getUnsigned(off, size, err);
  RelocAddrEntry e;
  bool found = Obj->find(*Section, *off, e);
  u64 locData = getUnsigned(off, size, err);
  if (!found || (err && *err))
    return locData;
  if (sectionIndex)
    *sectionIndex = e.SectionIndex;
  return e.Value;
}

std::pair<u64, DwarfFormat> DWARFDataExtractor::getInitialLength(u64 *off, DataError *err) const {
  if (*err)
    return {0, DWARF32};
  u64 pos = *off;
  u64 length = getRelocatedValue(4, &pos, nullptr, err);
  DwarfFormat format = DWARF32;
  if (length == DW_LENGTH_DWARF64) {
    length = getRelocatedValue(8, &pos, nullptr, err);
    format = DWARF64;
  } else if (length >= DW_LENGTH_lo_reserved) {
    *err = {DataError::ReservedLength, length};
  }
  if (*err)
    return {0, DWARF32};
  *off = pos;
  return {length, format};
}

// DWARFFormValue

std::optional<u8> dwarf::getFixedFormByteSize(Form form, FormParams params) {
  switch (form) {
  case DW_FORM_addr:
    if (params)
      return params.AddrSize;
    return std::nullopt;
  case DW_FORM_ref_addr:
    if (params)
      return params.getRefAddrByteSize();
    return std::nullopt;
  case DW_FORM_flag:
  case DW_FORM_data1:
  case DW_FORM_ref1:
  case DW_FORM_strx1:
  case DW_FORM_addrx1:
    return 1;
  case DW_FORM_data2:
  case DW_FORM_ref2:
  case DW_FORM_strx2:
  case DW_FORM_addrx2:
    return 2;
  case DW_FORM_strx3:
  case DW_FORM_addrx3:
    return 3;
  case DW_FORM_data4:
  case DW_FORM_ref4:
  case DW_FORM_ref_sup4:
  case DW_FORM_strx4:
  case DW_FORM_addrx4:
    return 4;
  case DW_FORM_strp:
  case DW_FORM_GNU_ref_alt:
  case DW_FORM_GNU_strp_alt:
  case DW_FORM_line_strp:
  case DW_FORM_sec_offset:
  case DW_FORM_strp_sup:
    if (params)
      return params.getDwarfOffsetByteSize();
    return std::nullopt;
  case DW_FORM_data8:
  case DW_FORM_ref8:
  case DW_FORM_ref_sig8:
  case DW_FORM_ref_sup8:
    return 8;
  case DW_FORM_flag_present:
  case DW_FORM_implicit_const:
    return 0;
  case DW_FORM_data16:
    return 16;
  default:
    return std::nullopt;
  }
}

bool DWARFFormValue::skipValue(dwarf::Form form, const DWARFDataExtractor &data, u64 *offsetPtr, FormParams params) {
  for (;;) {
    switch (form) {
    case DW_FORM_exprloc:
    case DW_FORM_block:
      *offsetPtr += data.getULEB128(offsetPtr);
      return true;
    case DW_FORM_block1:
      *offsetPtr += data.getU8(offsetPtr);
      return true;
    case DW_FORM_block2:
      *offsetPtr += data.getU16(offsetPtr);
      return true;
    case DW_FORM_block4:
      *offsetPtr += data.getU32(offsetPtr);
      return true;
    case DW_FORM_string:
      data.getCStr(offsetPtr);
      return true;
    case DW_FORM_sdata:
      data.getSLEB128(offsetPtr);
      return true;
    case DW_FORM_udata:
    case DW_FORM_ref_udata:
    case DW_FORM_strx:
    case DW_FORM_addrx:
    case DW_FORM_loclistx:
    case DW_FORM_rnglistx:
    case DW_FORM_GNU_addr_index:
    case DW_FORM_GNU_str_index:
      data.getULEB128(offsetPtr);
      return true;
    case DW_FORM_LLVM_addrx_offset:
      data.getULEB128(offsetPtr);
      *offsetPtr += 4;
      return true;
    case DW_FORM_indirect:
      form = dwarf::Form(data.getULEB128(offsetPtr));
      break;
    default: // the forms of a fixed size, and unknown forms
      std::optional<u8> fixedSize = getFixedFormByteSize(form, params);
      if (fixedSize)
        *offsetPtr += *fixedSize;
      return fixedSize.has_value();
    }
  }
}

bool DWARFFormValue::extractValue(const DWARFDataExtractor &d, u64 *offsetPtr, FormParams fp, const DWARFContext *ctx,
                                  const DWARFUnit *cu) {
  C = ctx;
  U = cu;
  bool indirect = false;
  bool isBlock = false;
  data = nullptr;
  DataError err;
  do {
    indirect = false;
    switch (Form) {
    case DW_FORM_addr:
    case DW_FORM_ref_addr: {
      u16 size = Form == DW_FORM_addr ? fp.AddrSize : fp.getRefAddrByteSize();
      uval = d.getRelocatedValue(size, offsetPtr, Form == DW_FORM_addr ? &SectionIndex : nullptr, &err);
      break;
    }
    case DW_FORM_exprloc:
    case DW_FORM_block:
      uval = d.getULEB128(offsetPtr, &err);
      isBlock = true;
      break;
    case DW_FORM_block1:
    case DW_FORM_block2:
    case DW_FORM_block4:
      uval = d.getUnsigned(offsetPtr, Form == DW_FORM_block1 ? 1 : Form == DW_FORM_block2 ? 2 : 4, &err);
      isBlock = true;
      break;
    case DW_FORM_data16:
      uval = 16;
      isBlock = true;
      break;
    case DW_FORM_sdata:
      sval = d.getSLEB128(offsetPtr, &err);
      break;
    case DW_FORM_udata:
    case DW_FORM_ref_udata:
    case DW_FORM_rnglistx:
    case DW_FORM_loclistx:
    case DW_FORM_GNU_addr_index:
    case DW_FORM_GNU_str_index:
    case DW_FORM_addrx:
    case DW_FORM_strx:
      uval = d.getULEB128(offsetPtr, &err);
      break;
    case DW_FORM_LLVM_addrx_offset:
      uval = d.getULEB128(offsetPtr, &err) << 32;
      uval |= d.getU32(offsetPtr, &err);
      break;
    case DW_FORM_string:
      cstr = d.getCStr(offsetPtr, &err);
      break;
    case DW_FORM_indirect:
      Form = dwarf::Form(d.getULEB128(offsetPtr, &err));
      indirect = true;
      break;
    case DW_FORM_strp:
    case DW_FORM_sec_offset:
    case DW_FORM_GNU_ref_alt:
    case DW_FORM_GNU_strp_alt:
    case DW_FORM_line_strp:
    case DW_FORM_strp_sup:
      uval = d.getRelocatedValue(fp.getDwarfOffsetByteSize(), offsetPtr, nullptr, &err);
      break;
    case DW_FORM_flag_present:
      uval = 1;
      break;
    case DW_FORM_implicit_const:
      break;
    default: {
      // The other forms of a fixed size, which does not depend on fp.
      std::optional<u8> size = getFixedFormByteSize(Form, fp);
      if (!size)
        return false; // llvm_unreachable in LLVM
      // Values of 4 and 8 bytes may be relocated; DW_FORM_ref_sig8 is a hash.
      uval = *size >= 4 && Form != DW_FORM_ref_sig8 ? d.getRelocatedValue(*size, offsetPtr, nullptr, &err)
                                                    : d.getUnsigned(offsetPtr, *size, &err);
    }
    }
  } while (indirect && !err);

  if (isBlock)
    data = reinterpret_cast<const u8 *>(d.getBytes(offsetPtr, uval, &err).data());
  return !err;
}

std::optional<SectionedAddress> DWARFFormValue::getAsSectionedAddress() const {
  switch (Form) {
  case DW_FORM_addr:
    return SectionedAddress{uval, SectionIndex};
  case DW_FORM_addrx:
  case DW_FORM_addrx1:
  case DW_FORM_addrx2:
  case DW_FORM_addrx3:
  case DW_FORM_addrx4:
  case DW_FORM_GNU_addr_index:
  case DW_FORM_LLVM_addrx_offset: {
    bool addrOffset = Form == DW_FORM_LLVM_addrx_offset;
    if (!U)
      return std::nullopt;
    std::optional<SectionedAddress> sa = U->getAddrOffsetSectionItem(addrOffset ? uval >> 32 : uval);
    if (sa && addrOffset)
      sa->Address += uval & 0xffffffff;
    return sa;
  }
  default:
    return std::nullopt;
  }
}

std::optional<u64> DWARFFormValue::getAsSectionOffset() const {
  switch (Form) {
  case DW_FORM_data4:
  case DW_FORM_data8:
    // Section offsets before DWARF 4.
    if (U && U->FormParams.Version > 3)
      return std::nullopt;
    [[fallthrough]];
  case DW_FORM_sec_offset:
  case DW_FORM_loclistx:
  case DW_FORM_rnglistx:
  case DW_FORM_strp:
  case DW_FORM_line_strp:
    return uval;
  default:
    return std::nullopt;
  }
}

std::optional<u64> DWARFFormValue::getAsUnsignedConstant() const {
  switch (Form) {
  case DW_FORM_data1:
  case DW_FORM_data2:
  case DW_FORM_data4:
  case DW_FORM_data8:
  case DW_FORM_data16:
  case DW_FORM_udata:
  case DW_FORM_implicit_const:
  case DW_FORM_flag:
  case DW_FORM_flag_present:
    return uval;
  default:
    return std::nullopt;
  }
}

const char *DWARFFormValue::getAsCString() const {
  u64 offset = uval;
  switch (Form) {
  case DW_FORM_string:
    return cstr;
  case DW_FORM_strx:
  case DW_FORM_strx1:
  case DW_FORM_strx2:
  case DW_FORM_strx3:
  case DW_FORM_strx4:
  case DW_FORM_GNU_str_index:
    if (!C || !U || !U->getStringOffsetSectionItem(uval, offset))
      return nullptr;
    break;
  case DW_FORM_strp:
  case DW_FORM_strp_sup:
  case DW_FORM_line_strp:
    if (!C)
      return nullptr;
    break;
  default:
    return nullptr;
  }
  const DWARFObject &obj = C->getDWARFObj();
  DWARFDataExtractor strData(Form == DW_FORM_line_strp ? obj.lineStrSection : obj.strSection,
                             isBigEndian(obj.file.data));
  return strData.getCStr(&offset);
}

const char *dwarf::toString(const std::optional<DWARFFormValue> &v, const char *dflt) {
  if (v)
    if (const char *s = v->getAsCString())
      return s;
  return dflt;
}

// DWARFAbbreviationDeclarationSet

// All callers of LLVM's function drop its error message.
bool DWARFAbbreviationDeclarationSet::extract(const DWARFDataExtractor &data, u64 offset, FormParams params) {
  u32 prevAbbrCode = 0;
  for (;;) {
    DWARFAbbreviationDeclaration d;
    DataError err;
    const u64 codeOffset = offset;
    d.Code = data.getULEB128(&offset, &err);
    if (err)
      return false;
    if (d.Code == 0)
      return true;
    d.CodeByteSize = offset - codeOffset;
    d.Tag = Tag(data.getULEB128(&offset, &err));
    d.HasChildren = data.getU8(&offset, &err) == 1;
    if (err || d.Tag == DW_TAG_null)
      return false;

    for (;;) {
      auto a = Attribute(data.getULEB128(&offset, &err));
      auto f = Form(data.getULEB128(&offset, &err));
      if (err)
        return false;
      if (!a && !f)
        break;
      if (!a || !f)
        return false;
      DWARFAbbreviationDeclaration::AttributeSpec spec{a, f, -1, 0};
      if (f == DW_FORM_implicit_const)
        spec.ImplicitConst = data.getSLEB128(&offset);
      if (std::optional<u8> size = getFixedFormByteSize(f, params)) {
        spec.ByteSize = *size;
        d.FixedAttributeSize += *size;
      } else {
        d.HasFixedAttributeSize = false;
      }
      d.AttributeSpecs.push_back(spec);
    }

    if (FirstAbbrCode == 0)
      FirstAbbrCode = d.Code;
    else if (prevAbbrCode + 1 != d.Code)
      FirstAbbrCode = UINT32_MAX;
    prevAbbrCode = d.Code;
    Decls.push_back(std::move(d));
  }
}

string DWARFAbbreviationDeclarationSet::getCodeRange() const {
  string buffer;
  for (const DWARFAbbreviationDeclaration *cur = Decls.data(), *end = cur + Decls.size(); cur != end;) {
    u32 rangeStart = cur->Code;
    buffer += std::to_string(rangeStart);
    u32 rangeEnd = rangeStart;
    while (++cur != end && cur->Code == rangeEnd + 1)
      ++rangeEnd;
    if (rangeStart != rangeEnd)
      buffer += "-" + std::to_string(rangeEnd);
    if (cur != end)
      buffer += ", ";
  }
  return buffer;
}

// DWARFUnit

Error DWARFUnitHeader::extract(const DWARFDataExtractor &debugInfo) {
  u64 offset = Offset;
  DataError err;
  std::tie(Length, FormParams.Format) = debugInfo.getInitialLength(&offset, &err);
  FormParams.Version = debugInfo.getU16(&offset, &err);
  const unsigned offsetSize = FormParams.getDwarfOffsetByteSize();
  if (FormParams.Version >= 5) {
    UnitType = debugInfo.getU8(&offset, &err);
    FormParams.AddrSize = debugInfo.getU8(&offset, &err);
    AbbrOffset = debugInfo.getRelocatedValue(offsetSize, &offset, nullptr, &err);
  } else {
    AbbrOffset = debugInfo.getRelocatedValue(offsetSize, &offset, nullptr, &err);
    FormParams.AddrSize = debugInfo.getU8(&offset, &err);
    UnitType = DW_UT_compile;
  }
  u64 typeOffset = 0;
  if (isTypeUnit()) {
    debugInfo.getU64(&offset, &err); // type_signature
    typeOffset = debugInfo.getUnsigned(&offset, offsetSize, &err);
  } else if (UnitType == DW_UT_split_compile || UnitType == DW_UT_skeleton) {
    debugInfo.getU64(&offset, &err); // dwo_id
  }

  if (err)
    return Error(format("DWARF unit at 0x%8.8" PRIx64 " cannot be parsed:\n", Offset) + err.message());

  Size = u8(offset - Offset);
  const u64 nextCUOffset = getNextUnitOffset();
  if (!debugInfo.isValidOffset(nextCUOffset - 1))
    return Error(format("DWARF unit from offset 0x%8.8" PRIx64 " incl. "
                        "to offset  0x%8.8" PRIx64 " excl. "
                        "extends past section size 0x%8.8zx",
                        Offset, nextCUOffset, debugInfo.size()));

  u16 version = FormParams.Version;
  if (version < 2 || version > 6)
    return Error(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                        "has unsupported version %" PRIu16 ", supported are 2-%u",
                        Offset, version, 6u));

  if (isTypeUnit() && typeOffset < Size)
    return Error(format("DWARF type unit at offset "
                        "0x%8.8" PRIx64 " "
                        "has its relocated type_offset 0x%8.8" PRIx64 " "
                        "pointing inside the header",
                        Offset, Offset + typeOffset));

  if (isTypeUnit() && typeOffset >= nextCUOffset - Offset)
    return Error(format("DWARF type unit from offset 0x%8.8" PRIx64 " incl. "
                        "to offset 0x%8.8" PRIx64 " excl. has its "
                        "relocated type_offset 0x%8.8" PRIx64 " pointing past the unit end",
                        Offset, nextCUOffset, Offset + typeOffset));

  // DWARFContext::checkAddressSizeSupported
  u8 addrSize = FormParams.AddrSize;
  if (addrSize != 2 && addrSize != 4 && addrSize != 8)
    return Error(format("DWARF unit at offset 0x%8.8" PRIx64 " has unsupported address size: %u"
                        " (supported are 2, 4, 8)",
                        Offset, addrSize));
  return Error::success();
}

DWARFDataExtractor DWARFUnit::getDebugInfoExtractor() const {
  const DWARFObject &obj = Context->getDWARFObj();
  return DWARFDataExtractor(obj, obj.infoSection, FormParams.AddrSize);
}

const DWARFAbbreviationDeclarationSet *DWARFUnit::getAbbreviations() const {
  if (!Abbrevs)
    Abbrevs = Context->getAbbreviationDeclarationSet(AbbrOffset, FormParams);
  return Abbrevs;
}

// DWARFDebugInfoEntry::extractFast. Sets `abbrevDecl` to null for a null DIE.
static bool extractFast(const DWARFUnit &u, u64 *offsetPtr, const DWARFDataExtractor &debugInfoData, u64 uEndOffset,
                        bool warn, const DWARFAbbreviationDeclaration *&abbrevDecl) {
  u64 offset = *offsetPtr;
  if (unlikely(offset >= uEndOffset)) {
    if (warn)
      u.Context->warn(format("DWARF unit from offset 0x%8.8" PRIx64 " incl. "
                             "to offset 0x%8.8" PRIx64 " excl. "
                             "tries to read DIEs at offset 0x%8.8" PRIx64,
                             u.Offset, uEndOffset, offset));
    return false;
  }
  const u8 *begin = reinterpret_cast<const u8 *>(debugInfoData.getData().data());
  unsigned n = 0;
  const char *error = nullptr;
  u64 abbrCode = decodeULEB128(begin + offset, &n, begin + debugInfoData.size(), &error);
  // A code that fails to decode is a null DIE that does not advance.
  if (!error)
    *offsetPtr += n;
  if (abbrCode == 0) {
    abbrevDecl = nullptr;
    return true;
  }
  const DWARFAbbreviationDeclarationSet *abbrevSet = u.getAbbreviations();
  if (unlikely(!abbrevSet)) {
    if (warn)
      u.Context->warn(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                             "contains invalid abbreviation set offset 0x%" PRIx64,
                             u.Offset, u.AbbrOffset));
    *offsetPtr = offset;
    return false;
  }
  abbrevDecl = abbrevSet->getAbbreviationDeclaration(abbrCode);
  if (unlikely(!abbrevDecl)) {
    if (warn)
      u.Context->warn(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                             "contains invalid abbreviation %" PRIu64 " at "
                             "offset 0x%8.8" PRIx64 ", valid abbreviations are %s",
                             u.Offset, abbrCode, *offsetPtr, abbrevSet->getCodeRange().c_str()));
    *offsetPtr = offset;
    return false;
  }
  if (likely(abbrevDecl->HasFixedAttributeSize)) {
    *offsetPtr += abbrevDecl->FixedAttributeSize;
    return true;
  }
  for (const DWARFAbbreviationDeclaration::AttributeSpec &spec : abbrevDecl->AttributeSpecs) {
    if (likely(spec.ByteSize >= 0)) {
      *offsetPtr += spec.ByteSize;
    } else if (!DWARFFormValue::skipValue(spec.Form, debugInfoData, offsetPtr, u.FormParams)) {
      if (warn)
        u.Context->warn(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                               "contains invalid FORM_* 0x%" PRIx16 " at offset 0x%8.8" PRIx64,
                               u.Offset, u16(spec.Form), *offsetPtr));
      *offsetPtr = offset;
      return false;
    }
  }
  return true;
}

// Returns what Dies.size() would be; visit() runs at each Dies.push_back().
template <class V> u32 DWARFUnit::extractDIEsToVector(bool appendCUDie, bool appendNonCUDies, bool warn, V &&visit) {
  u32 numDies = appendCUDie ? 0 : 1;
  if (!appendCUDie && !appendNonCUDies)
    return numDies;
  u64 dieOffset = Offset + Size;
  u64 nextCUOffset = getNextUnitOffset();
  DWARFDataExtractor debugInfoData = getDebugInfoExtractor();
  // Parents.size() of the LLVM loop.
  i64 parents = appendCUDie ? 1 : 2;
  bool isCUDie = true;
  do {
    u64 offset = dieOffset;
    const DWARFAbbreviationDeclaration *abbrDecl;
    if (!extractFast(*this, &dieOffset, debugInfoData, nextCUOffset, warn, abbrDecl))
      break;
    if (isCUDie) {
      if (appendCUDie) {
        UnitDieAbbrev = abbrDecl;
        visit(DWARFDie{this, offset, abbrDecl});
        ++numDies;
      }
      if (!appendNonCUDies)
        break;
    } else {
      visit(DWARFDie{this, offset, abbrDecl});
      ++numDies;
    }
    if (abbrDecl) {
      if (abbrDecl->HasChildren) {
        if (appendCUDie || !isCUDie)
          ++parents;
      } else if (isCUDie) {
        break;
      }
    } else {
      --parents;
    }
    isCUDie = false;
  } while (parents > 1);
  return numDies;
}

void DWARFUnit::extractDIEsIfNeeded(bool cuDieOnly) {
  if (Error e = tryExtractDIEsIfNeeded(cuDieOnly))
    Context->recoverableError(std::move(e.msg));
}

// Checks the contribution whose entries start at `offset`:
// parseDWARF{32,64}StringOffsetsTableHeader and validateContributionSize.
static Error checkStringOffsetsTable(const DWARFDataExtractor &da, const FormParams &params, u64 offset) {
  const bool is64 = params.Format == DWARF64;
  const unsigned headerSize = is64 ? 16 : 8;
  if (offset < headerSize)
    return Error(is64 ? "insufficient space for 64 bit header prefix" : "insufficient space for 32 bit header prefix");
  u64 pos = offset - headerSize;
  if (!da.isValidOffsetForDataOfSize(pos, headerSize))
    return Error("section offset exceeds section size");
  u64 size = da.getU32(&pos);
  if (is64) {
    if (size != DW_LENGTH_DWARF64)
      return Error("32 bit contribution referenced from a 64 bit unit");
    size = da.getU64(&pos);
  } else if (size >= DW_LENGTH_lo_reserved) {
    return Error("invalid length");
  }
  // The length counts the version and the padding.
  size -= 4;
  u64 validationSize = alignTo(size, params.getDwarfOffsetByteSize());
  if (validationSize < size || !da.isValidOffsetForDataOfSize(u32(offset), validationSize))
    return Error("length exceeds section size");
  return Error::success();
}

Error DWARFUnit::tryExtractDIEsIfNeeded(bool cuDieOnly) {
  if ((cuDieOnly && NumDies != 0) || NumDies > 1)
    return Error::success();
  if (NumDies == 1 && !(UnitDieAbbrev && UnitDieAbbrev->HasChildren))
    return Error::success();

  bool hasCUDie = NumDies != 0;
  NumDies = extractDIEsToVector(!hasCUDie, !cuDieOnly, true, [](const DWARFDie &) {});

  if (NumDies == 0 || hasCUDie)
    return Error::success();

  DWARFDie unitDie{this, Offset + Size, UnitDieAbbrev};
  AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_addr_base));
  if (!AddrOffsetSectionBase)
    AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_GNU_addr_base));
  RangeSectionBase = toSectionOffset(unitDie.find(DW_AT_rnglists_base))
                         .value_or(FormParams.Version < 5         ? 0
                                   : FormParams.Format == DWARF64 ? 20
                                                                  : 12);

  if (FormParams.Version >= 5) {
    // determineStringOffsetsTableContribution
    if (std::optional<u64> offset = toSectionOffset(unitDie.find(DW_AT_str_offsets_base))) {
      const DWARFObject &obj = Context->getDWARFObj();
      DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
      if (Error e = checkStringOffsetsTable(da, FormParams, *offset))
        return Error("invalid reference to or invalid content in "
                     ".debug_str_offsets[.dwo]: " +
                     e.msg);
      StrOffsetsBase = offset;
    }
  }
  return Error::success();
}

DWARFDie DWARFUnit::getUnitDIE() {
  extractDIEsIfNeeded(true);
  if (NumDies == 0)
    return DWARFDie();
  return DWARFDie{this, Offset + Size, UnitDieAbbrev};
}

template <class V> void DWARFUnit::forEachDie(V &&visit) {
  extractDIEsIfNeeded(false);
  if (NumDies != 0)
    extractDIEsToVector(true, NumDies > 1, false, visit);
}

std::optional<SectionedAddress> DWARFUnit::getAddrOffsetSectionItem(u32 index) const {
  if (!AddrOffsetSectionBase)
    return std::nullopt;
  const DWARFObject &obj = Context->getDWARFObj();
  const u8 addrSize = FormParams.AddrSize;
  u64 offset = *AddrOffsetSectionBase + u32(index * addrSize);
  if (obj.addrSection.Data.size() < offset + addrSize)
    return std::nullopt;
  DWARFDataExtractor da(obj, obj.addrSection, addrSize);
  u64 section;
  u64 address = da.getRelocatedAddress(&offset, &section);
  return SectionedAddress{address, section};
}

bool DWARFUnit::getStringOffsetSectionItem(u32 index, u64 &result) const {
  if (!StrOffsetsBase)
    return false;
  const DWARFObject &obj = Context->getDWARFObj();
  unsigned itemSize = FormParams.getDwarfOffsetByteSize();
  u64 offset = *StrOffsetsBase + u32(index * itemSize);
  if (obj.strOffsetsSection.Data.size() < offset + itemSize)
    return false;
  DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
  result = da.getRelocatedValue(itemSize, &offset);
  return true;
}

// DWARFDie

// DWARFDebugRangeList::extract and getAbsoluteRanges in one pass.
Error DWARFUnit::extractRangeList(u64 offset, std::optional<SectionedAddress> baseAddr,
                                  std::vector<DWARFAddressRange> &res) const {
  const DWARFObject &obj = Context->getDWARFObj();
  const u8 addressSize = FormParams.AddrSize;
  DWARFDataExtractor data(obj, obj.rangesSection, addressSize);
  if (!data.isValidOffset(offset))
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
  const u64 baseSelection = computeTombstoneAddress(addressSize);
  const u64 tombstone = baseSelection - 1;
  for (;;) {
    u64 sectionIndex = UndefSection;
    u64 prevOffset = offset;
    u64 startAddress = data.getRelocatedAddress(&offset);
    u64 endAddress = data.getRelocatedAddress(&offset, &sectionIndex);
    if (offset != prevOffset + 2 * addressSize)
      return Error(format("invalid range list entry at offset 0x%" PRIx64, prevOffset));
    if (startAddress == 0 && endAddress == 0)
      return Error::success();
    if (startAddress == baseSelection) {
      baseAddr = SectionedAddress{endAddress, sectionIndex};
      continue;
    }
    if (startAddress == tombstone)
      continue;
    DWARFAddressRange e{startAddress, endAddress, sectionIndex};
    if (baseAddr) {
      if (baseAddr->Address == tombstone)
        continue;
      e.LowPC += baseAddr->Address;
      e.HighPC += baseAddr->Address;
      if (e.SectionIndex == UndefSection)
        e.SectionIndex = baseAddr->SectionIndex;
    }
    res.push_back(e);
  }
}

// DWARFListTableBase::findList on a table without a parsed header, and
// DWARFDebugRnglist::getAbsoluteRanges in one pass.
Error DWARFUnit::extractRnglist(u64 offset, std::optional<SectionedAddress> baseAddr,
                                std::vector<DWARFAddressRange> &res) const {
  const DWARFObject &obj = Context->getDWARFObj();
  DWARFDataExtractor data(obj, obj.rnglistsSection, FormParams.AddrSize);
  if (offset >= data.size())
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
  static const char *const names[] = {"DW_RLE_end_of_list",   "DW_RLE_base_addressx", "DW_RLE_startx_endx",
                                      "DW_RLE_startx_length", "DW_RLE_offset_pair",   "DW_RLE_base_address",
                                      "DW_RLE_start_end",     "DW_RLE_start_length"};
  enum { end_of_list, base_addressx, startx_endx, startx_length, offset_pair, base_address, start_end, start_length };
  const u64 tombstone = computeTombstoneAddress(FormParams.AddrSize);
  auto addrx = [&](u64 index) { return getAddrOffsetSectionItem(index).value_or(SectionedAddress()); };
  while (data.isValidOffset(offset)) {
    // RangeListEntry::extract
    const u64 entryOffset = offset;
    u8 encoding = data.getU8(&offset);
    DataError err;
    DWARFAddressRange e{0, 0, UndefSection};
    bool isRange = true;
    switch (encoding) {
    case end_of_list:
      return Error::success();
    case base_addressx: {
      u64 index = data.getULEB128(&offset, &err);
      baseAddr = getAddrOffsetSectionItem(index).value_or(SectionedAddress{index, UndefSection});
      isRange = false;
      break;
    }
    case base_address:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      baseAddr = SectionedAddress{e.LowPC, e.SectionIndex};
      isRange = false;
      break;
    case startx_endx:
    case startx_length: {
      SectionedAddress start = addrx(data.getULEB128(&offset, &err));
      u64 value = data.getULEB128(&offset, &err);
      e = {start.Address, encoding == startx_endx ? addrx(value).Address : start.Address + value, start.SectionIndex};
      break;
    }
    case offset_pair:
      e.LowPC = data.getULEB128(&offset, &err);
      e.HighPC = data.getULEB128(&offset, &err);
      if (baseAddr) {
        isRange = e.LowPC != tombstone && baseAddr->Address != tombstone;
        e.LowPC += baseAddr->Address;
        e.HighPC += baseAddr->Address;
        e.SectionIndex = baseAddr->SectionIndex;
      }
      break;
    case start_end:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      e.HighPC = data.getRelocatedAddress(&offset, nullptr, &err);
      break;
    case start_length:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      e.HighPC = e.LowPC + data.getULEB128(&offset, &err);
      break;
    default:
      return Error(format("unknown rnglists encoding 0x%" PRIx32 " at offset 0x%" PRIx64, u32(encoding), entryOffset));
    }
    if (err)
      return Error(format("read past end of table when reading %s encoding at "
                          "offset 0x%" PRIx64,
                          names[encoding], entryOffset));
    if (!isRange || e.LowPC == tombstone)
      continue;
    if ((encoding == start_end || encoding == start_length) && baseAddr && e.SectionIndex == UndefSection)
      e.SectionIndex = baseAddr->SectionIndex;
    res.push_back(e);
  }
  return Error(format("no end of list marker detected at end of %s table "
                      "starting at offset 0x%" PRIx64,
                      ".debug_rnglists", u64(0)));
}

Error DWARFUnit::collectAddressRanges(std::vector<DWARFAddressRange> &ranges) {
  DWARFDie unitDie = getUnitDIE();
  if (!unitDie)
    return Error("No unit DIE");

  std::optional<DWARFFormValue> low = unitDie.find(DW_AT_low_pc);
  std::optional<SectionedAddress> lowPC = toSectionedAddress(low);
  if (lowPC && lowPC->Address != computeTombstoneAddress(FormParams.AddrSize)) {
    std::optional<DWARFFormValue> high = unitDie.find(DW_AT_high_pc);
    std::optional<u64> highPC;
    if (std::optional<SectionedAddress> address = toSectionedAddress(high))
      highPC = address->Address;
    else if (high && (highPC = high->getAsUnsignedConstant()))
      *highPC += lowPC->Address;
    if (highPC) {
      ranges.push_back({lowPC->Address, *highPC, lowPC->SectionIndex});
      return Error::success();
    }
  }

  std::optional<DWARFFormValue> value = unitDie.find(DW_AT_ranges);
  if (!value)
    return Error::success();
  // LLVM dereferences an empty optional for a form of another class, which
  // reads the form.
  u64 offset = value->getAsSectionOffset().value_or(value->Form);
  // DWARF v5 describes address ranges in .debug_rnglists.
  const bool isV5 = FormParams.Version >= 5;
  const DWARFObject &obj = Context->getDWARFObj();
  const unsigned offsetSize = FormParams.getDwarfOffsetByteSize();
  if (value->Form == DW_FORM_rnglistx) {
    // getRnglistOffset: an offset entry past the end reads as 0.
    u64 entry = RangeSectionBase + u32(offsetSize * u32(offset));
    offset = RangeSectionBase +
             DWARFDataExtractor(obj, isV5 ? obj.rnglistsSection : obj.rangesSection, 0).getUnsigned(&entry, offsetSize);
  }
  // getBaseAddress
  if (!low)
    lowPC = toSectionedAddress(unitDie.find(DW_AT_entry_pc));
  Error e = isV5 ? extractRnglist(offset, lowPC, ranges) : extractRangeList(RangeSectionBase + offset, lowPC, ranges);
  if (e)
    e.msg = "decoding address ranges: " + e.msg;
  return e;
}

std::optional<DWARFFormValue> DWARFDie::find(Attribute attr) const {
  if (!AbbrevDecl)
    return std::nullopt;
  DWARFDataExtractor debugInfoData = U->getDebugInfoExtractor();
  u64 offset = Offset + AbbrevDecl->CodeByteSize;
  for (const DWARFAbbreviationDeclaration::AttributeSpec &spec : AbbrevDecl->AttributeSpecs) {
    if (spec.Attr != attr) {
      DWARFFormValue::skipValue(spec.Form, debugInfoData, &offset, U->FormParams);
      continue;
    }
    DWARFFormValue value(spec.Form);
    value.sval = spec.ImplicitConst;
    if (value.extractValue(debugInfoData, &offset, U->FormParams, U->Context, U))
      return value;
    break;
  }
  return std::nullopt;
}

// DWARFDebugLine

bool DWARFDebugLine::LineTable::hasFileAtIndex(u64 fileIndex) const {
  if (FormParams.Version >= 5)
    return fileIndex < FileNames.size();
  return fileIndex != 0 && fileIndex <= FileNames.size();
}

static Error parseV2DirFileTables(const DWARFDataExtractor &debugLineData, u64 *offsetPtr,
                                  std::vector<DWARFFormValue> &includeDirectories,
                                  std::vector<DWARFDebugLine::FileNameEntry> &fileNames) {
  DataError err;
  for (;;) {
    string_view s = debugLineData.getCStrRef(offsetPtr, &err);
    if (err)
      return Error("include directories table was not null "
                   "terminated before the end of the prologue");
    if (s.empty())
      break;
    includeDirectories.push_back(s.data());
  }
  for (;;) {
    string_view name = debugLineData.getCStrRef(offsetPtr, &err);
    if (!err && name.empty())
      return Error::success();
    u64 dirIdx = debugLineData.getULEB128(offsetPtr, &err);
    debugLineData.getULEB128(offsetPtr, &err); // modification time
    debugLineData.getULEB128(offsetPtr, &err); // length
    if (err)
      return Error("file names table was not null terminated before "
                   "the end of the prologue");
    fileNames.push_back({name.data(), dirIdx});
  }
}

namespace {
enum LineNumberEntryFormat : u32 {
  DW_LNCT_path = 0x01,
  DW_LNCT_directory_index = 0x02,
  DW_LNCT_MD5 = 0x05,
};
struct ContentDescriptor {
  u32 Type;
  Form Form;
};
} // namespace

static Error parseV5EntryFormat(const DWARFDataExtractor &debugLineData, u64 *offsetPtr,
                                std::vector<ContentDescriptor> &descriptors) {
  DataError err;
  int formatCount = debugLineData.getU8(offsetPtr, &err);
  bool hasPath = false;
  for (int i = 0; i != formatCount && !err; ++i) {
    ContentDescriptor descriptor;
    descriptor.Type = debugLineData.getULEB128(offsetPtr, &err);
    descriptor.Form = Form(debugLineData.getULEB128(offsetPtr, &err));
    if (descriptor.Type == DW_LNCT_path)
      hasPath = true;
    descriptors.push_back(descriptor);
  }
  if (err)
    return Error("failed to parse entry content descriptors: " + err.message());
  if (!hasPath)
    return Error("failed to parse entry content descriptions"
                 " because no path was found");
  return Error::success();
}

static Error parseV5DirFileTables(const DWARFDataExtractor &debugLineData, u64 *offsetPtr, const FormParams &formParams,
                                  const DWARFContext &ctx, const DWARFUnit *u,
                                  std::vector<DWARFFormValue> &includeDirectories,
                                  std::vector<DWARFDebugLine::FileNameEntry> &fileNames) {
  std::vector<ContentDescriptor> dirDescriptors;
  if (Error e = parseV5EntryFormat(debugLineData, offsetPtr, dirDescriptors))
    return e;
  u64 dirEntryCount = debugLineData.getULEB128(offsetPtr);
  for (u64 i = 0; i != dirEntryCount; ++i) {
    for (ContentDescriptor descriptor : dirDescriptors) {
      DWARFFormValue value(descriptor.Form);
      if (descriptor.Type == DW_LNCT_path) {
        if (!value.extractValue(debugLineData, offsetPtr, formParams, &ctx, u))
          return Error("failed to parse directory entry because "
                       "extracting the form value failed");
        includeDirectories.push_back(value);
      } else if (!DWARFFormValue::skipValue(descriptor.Form, debugLineData, offsetPtr, formParams)) {
        return Error("failed to parse directory entry because "
                     "skipping the form value failed");
      }
    }
  }

  std::vector<ContentDescriptor> fileDescriptors;
  if (Error e = parseV5EntryFormat(debugLineData, offsetPtr, fileDescriptors))
    return e;
  u64 fileEntryCount = debugLineData.getULEB128(offsetPtr);
  for (u64 i = 0; i != fileEntryCount; ++i) {
    DWARFDebugLine::FileNameEntry fileEntry;
    for (ContentDescriptor descriptor : fileDescriptors) {
      DWARFFormValue value(descriptor.Form);
      if (!value.extractValue(debugLineData, offsetPtr, formParams, &ctx, u))
        return Error("failed to parse file entry because "
                     "extracting the form value failed");
      switch (descriptor.Type) {
      case DW_LNCT_path:
        fileEntry.Name = value;
        break;
      case DW_LNCT_directory_index:
        fileEntry.DirIdx = value.getAsUnsignedConstant().value_or(0);
        break;
      case DW_LNCT_MD5:
        // getAsBlock() must give 16 bytes; `data` is set for block forms.
        if (!value.data || value.uval != 16)
          return Error("failed to parse file entry because the MD5 hash is invalid");
        break;
      default:
        break;
      }
    }
    fileNames.push_back(fileEntry);
  }
  return Error::success();
}

static void report(Diags &diags, string msg) { diags.push_back({Diag::Report, std::move(msg)}); }

Error DWARFDebugLine::LineTable::parsePrologue(DWARFDataExtractor debugLineData, u64 *offsetPtr,
                                               const DWARFContext &ctx, const DWARFUnit *u, Diags &recoverable) {
  u64 offset = *offsetPtr;
  const string prefix = format("parsing line table prologue at offset 0x%8.8" PRIx64, offset);
  DataError err;
  std::tie(TotalLength, FormParams.Format) = debugLineData.getInitialLength(&offset, &err);
  debugLineData = DWARFDataExtractor(debugLineData, offset + TotalLength);
  const u16 version = debugLineData.getU16(&offset, &err);
  FormParams.Version = version;
  if (!err && !(version >= 2 && version <= 6))
    return Error(prefix + ": unsupported version " + std::to_string(version));

  if (version >= 5) {
    const u8 addrSize = debugLineData.getU8(&offset, &err);
    const u8 dataAddrSize = debugLineData.getAddressSize();
    FormParams.AddrSize = addrSize;
    if (!err && dataAddrSize == 0 && addrSize != 4 && addrSize != 8)
      report(recoverable, prefix + ": invalid address size " + std::to_string(addrSize));
    else if (!err && dataAddrSize != 0 && dataAddrSize != addrSize)
      report(recoverable, prefix + ": address size " + std::to_string(addrSize) +
                              " doesn't match architecture address size " + std::to_string(dataAddrSize));
    debugLineData.getU8(&offset, &err); // segment_selector_size
  }

  const u64 prologueLength =
      debugLineData.getRelocatedValue(FormParams.getDwarfOffsetByteSize(), &offset, nullptr, &err);
  const u64 endPrologueOffset = prologueLength + offset;
  debugLineData = DWARFDataExtractor(debugLineData, endPrologueOffset);
  MinInstLength = debugLineData.getU8(&offset, &err);
  if (version >= 4)
    MaxOpsPerInst = debugLineData.getU8(&offset, &err);
  debugLineData.getU8(&offset, &err); // default_is_stmt
  LineBase = debugLineData.getU8(&offset, &err);
  LineRange = debugLineData.getU8(&offset, &err);
  OpcodeBase = debugLineData.getU8(&offset, &err);
  if (!err && OpcodeBase == 0)
    report(recoverable, prefix + " found opcode base of 0. Assuming no "
                                 "standard opcodes");
  for (u32 i = 1; i < OpcodeBase; ++i)
    StandardOpcodeLengths.push_back(debugLineData.getU8(&offset, &err));
  if (err)
    return Error(prefix + ": " + err.message());

  Error e = version >= 5
                ? parseV5DirFileTables(debugLineData, &offset, FormParams, ctx, u, IncludeDirectories, FileNames)
                : parseV2DirFileTables(debugLineData, &offset, IncludeDirectories, FileNames);
  if (e)
    report(recoverable, format("parsing line table prologue at 0x%8.8" PRIx64
                               " found an invalid directory or file table description at"
                               " 0x%8.8" PRIx64 "\n",
                               *offsetPtr, offset) +
                            e.msg);
  else if (offset != endPrologueOffset)
    report(recoverable, format("unknown data in line table prologue at offset 0x%8.8" PRIx64
                               ": parsing ended (at offset 0x%8.8" PRIx64
                               ") before reaching the prologue end at offset 0x%8.8" PRIx64,
                               *offsetPtr, offset, endPrologueOffset));
  *offsetPtr = endPrologueOffset;
  return Error::success();
}

Error DWARFDebugLine::LineTable::parse(const DWARFDataExtractor &debugLineData, u64 offset, const DWARFContext &ctx,
                                       const DWARFUnit *u, Diags &recoverable) {
  enum {
    DW_LNS_copy = 1,
    DW_LNS_advance_pc,
    DW_LNS_advance_line,
    DW_LNS_set_file,
    DW_LNS_set_column,
    DW_LNS_negate_stmt,
    DW_LNS_set_basic_block,
    DW_LNS_const_add_pc,
    DW_LNS_fixed_advance_pc,
    DW_LNS_set_prologue_end,
    DW_LNS_set_epilogue_begin,
    DW_LNS_set_isa,
    DW_LNE_end_sequence = 1,
    DW_LNE_set_address,
    DW_LNE_define_file,
    DW_LNE_set_discriminator,
  };
  const u64 debugLineOffset = offset;
  if (Error e = parsePrologue(debugLineData, &offset, ctx, u, recoverable))
    return e;

  u64 programLength = TotalLength + getUnitLengthFieldByteSize(FormParams.Format);
  if (!debugLineData.isValidOffsetForDataOfSize(debugLineOffset, programLength)) {
    u64 bytesRemaining = debugLineData.size() - debugLineOffset;
    report(recoverable, format("line table program with offset 0x%8.8" PRIx64 " has length 0x%8.8" PRIx64
                               " but only 0x%8.8" PRIx64 " bytes are available",
                               debugLineOffset, programLength, bytesRemaining));
    programLength = bytesRemaining;
  }

  const u64 endOffset = debugLineOffset + programLength;
  DWARFDataExtractor tableData(debugLineData, endOffset);
  if (tableData.getAddressSize() == 0)
    tableData.setAddressSize(FormParams.AddrSize);

  // The state machine: DWARFDebugLine::ParsingState.
  Row row;
  Sequence sequence;
  bool inSequence = false, tombstonedAddress = false;
  bool reportAdvanceAddrProblem = true, reportBadLineRange = true;
  u8 opcode;
  u64 opcodeOffset;

  auto emitRow = [&] {
    if (tombstonedAddress)
      return;
    if (!inSequence) {
      inSequence = true;
      sequence.LowPC = row.Address.Address;
      sequence.FirstRowIndex = Rows.size();
    }
    Rows.push_back(row);
    if (!row.EndSequence)
      return;
    sequence.HighPC = row.Address.Address;
    sequence.LastRowIndex = Rows.size();
    sequence.SectionIndex = row.Address.SectionIndex;
    if (sequence.LowPC < sequence.HighPC)
      Sequences.push_back(sequence);
  };
  auto reportOpcode = [&](const string &problem) {
    static const char *const names[] = {"DW_LNS_extended_op",      "DW_LNS_copy",
                                        "DW_LNS_advance_pc",       "DW_LNS_advance_line",
                                        "DW_LNS_set_file",         "DW_LNS_set_column",
                                        "DW_LNS_negate_stmt",      "DW_LNS_set_basic_block",
                                        "DW_LNS_const_add_pc",     "DW_LNS_fixed_advance_pc",
                                        "DW_LNS_set_prologue_end", "DW_LNS_set_epilogue_begin",
                                        "DW_LNS_set_isa"};
    report(recoverable, format("line table program at offset 0x%8.8" PRIx64
                               " contains a %s opcode at offset 0x%8.8" PRIx64 ", but the prologue ",
                               debugLineOffset,
                               opcode >= OpcodeBase        ? "special"
                               : opcode < std::size(names) ? names[opcode]
                                                           : "(null)",
                               opcodeOffset) +
                            problem);
  };
  auto advanceAddrOpIndex = [&](u64 operationAdvance) {
    if (reportAdvanceAddrProblem) {
      reportAdvanceAddrProblem = false;
      if (FormParams.Version >= 4 && MaxOpsPerInst == 0)
        reportOpcode("maximum_operations_per_instruction value is 0, which is "
                     "invalid. Assuming a value of 1 instead");
      if (MaxOpsPerInst > 1)
        reportOpcode("maximum_operations_per_instruction value is " + std::to_string(i8(MaxOpsPerInst)) +
                     ", which is experimentally supported, so line number "
                     "information may be incorrect");
      if (MinInstLength == 0)
        reportOpcode("minimum_instruction_length value is 0, which prevents "
                     "any address advancing");
    }
    u8 maxOpsPerInst = std::max(MaxOpsPerInst, u8(1));
    row.Address.Address += ((row.OpIndex + operationAdvance) / maxOpsPerInst) * MinInstLength;
    row.OpIndex = (row.OpIndex + operationAdvance) % maxOpsPerInst;
  };
  // Returns the adjusted opcode. As in LLVM, 8 stands for 255 even if the
  // opcode base makes it a special opcode.
  auto advanceForOpcode = [&] {
    if (reportBadLineRange && LineRange == 0) {
      reportBadLineRange = false;
      reportOpcode("line_range value is 0. The address and line will not be "
                   "adjusted");
    }
    u8 adjustedOpcode = (opcode == DW_LNS_const_add_pc ? 255 : opcode) - OpcodeBase;
    advanceAddrOpIndex(LineRange != 0 ? adjustedOpcode / LineRange : 0);
    return adjustedOpcode;
  };

  while (offset < endOffset) {
    DataError err;
    opcodeOffset = offset;
    opcode = tableData.getU8(&offset, &err);

    if (opcode == 0) {
      u64 len = tableData.getULEB128(&offset, &err);
      const u64 extOffset = offset;
      if (len == 0) {
        if (err)
          report(recoverable, err.message());
        continue;
      }

      switch (tableData.getU8(&offset, &err)) {
      case DW_LNE_end_sequence:
        row.EndSequence = true;
        emitRow();
        row = {};
        inSequence = false;
        break;

      case DW_LNE_set_address: {
        const u8 extractorAddressSize = tableData.getAddressSize();
        const u64 opcodeAddressSize = len - 1;
        if (extractorAddressSize != opcodeAddressSize && extractorAddressSize != 0)
          report(recoverable, format("mismatching address size at offset 0x%8.8" PRIx64 " expected 0x%2.2" PRIx8
                                     " found 0x%2.2" PRIx64,
                                     extOffset, extractorAddressSize, opcodeAddressSize));
        if (opcodeAddressSize != 1 && opcodeAddressSize != 2 && opcodeAddressSize != 4 && opcodeAddressSize != 8) {
          report(recoverable, format("address size 0x%2.2" PRIx64
                                     " of DW_LNE_set_address opcode at offset 0x%8.8" PRIx64 " is unsupported",
                                     opcodeAddressSize, extOffset));
          tableData.skip(&offset, opcodeAddressSize, &err);
        } else {
          row.Address.Address =
              tableData.getRelocatedValue(opcodeAddressSize, &offset, &row.Address.SectionIndex, &err);
          row.OpIndex = 0;
          tombstonedAddress = row.Address.Address == computeTombstoneAddress(opcodeAddressSize);
        }
        break;
      }

      case DW_LNE_define_file: {
        const char *name = tableData.getCStr(&offset, &err);
        u64 dirIdx = tableData.getULEB128(&offset, &err);
        tableData.getULEB128(&offset, &err); // modification time
        tableData.getULEB128(&offset, &err); // length
        FileNames.push_back({name, dirIdx});
        break;
      }

      case DW_LNE_set_discriminator:
        tableData.getULEB128(&offset, &err);
        break;

      default:
        tableData.skip(&offset, len - 1, &err);
        break;
      }
      if (err)
        report(recoverable, err.message());
      else if (offset != extOffset + len)
        report(recoverable, format("unexpected line op length at offset 0x%8.8" PRIx64 " expected 0x%2.2" PRIx64
                                   " found 0x%2.2" PRIx64,
                                   extOffset, len, offset - extOffset));
      offset = extOffset + len;
      continue;
    }

    if (opcode >= OpcodeBase) {
      u8 adjustedOpcode = advanceForOpcode();
      if (LineRange != 0)
        row.Line += LineBase + adjustedOpcode % LineRange;
      emitRow();
      continue;
    }

    switch (opcode) {
    case DW_LNS_copy:
      emitRow();
      break;
    case DW_LNS_advance_pc: {
      u64 operand = tableData.getULEB128(&offset, &err);
      if (!err)
        advanceAddrOpIndex(operand);
      break;
    }
    case DW_LNS_advance_line:
      row.Line += tableData.getSLEB128(&offset, &err);
      break;
    case DW_LNS_set_file:
      row.File = tableData.getULEB128(&offset, &err);
      break;
    case DW_LNS_const_add_pc:
      advanceForOpcode();
      break;
    case DW_LNS_fixed_advance_pc:
      row.Address.Address += u16(tableData.getRelocatedValue(2, &offset, nullptr, &err));
      row.OpIndex = 0;
      break;
    // State that lld does not read.
    case DW_LNS_negate_stmt:
    case DW_LNS_set_basic_block:
    case DW_LNS_set_prologue_end:
    case DW_LNS_set_epilogue_begin:
      break;
    case DW_LNS_set_column:
    case DW_LNS_set_isa:
      tableData.getULEB128(&offset, &err);
      break;
    default:
      // An unknown standard opcode: skip its operands.
      for (u8 i = StandardOpcodeLengths[opcode - 1]; i != 0 && !err; --i)
        tableData.getULEB128(&offset, &err);
      break;
    }
    if (err)
      return Error(err.message());
  }

  if (inSequence)
    report(recoverable,
           format("last sequence in debug line table at offset 0x%8.8" PRIx64 " is not terminated", debugLineOffset));

  Rows.shrink_to_fit();
  std::stable_sort(Sequences.begin(), Sequences.end(), [](const Sequence &l, const Sequence &r) {
    return std::tie(l.SectionIndex, l.HighPC) < std::tie(r.SectionIndex, r.HighPC);
  });
  return Error::success();
}

const DWARFDebugLine::Row *DWARFDebugLine::LineTable::lookupAddress(SectionedAddress address) const {
  // Search the sequences of the section, then those without a section.
  for (u64 section : {address.SectionIndex, UndefSection}) {
    const auto key = std::tie(section, address.Address);
    auto seq = std::partition_point(Sequences.begin(), Sequences.end(),
                                    [&](const Sequence &s) { return std::tie(s.SectionIndex, s.HighPC) <= key; });
    if (seq == Sequences.end() || seq->SectionIndex != section || address.Address < seq->LowPC)
      continue;
    return &*std::partition_point(
               Rows.begin() + seq->FirstRowIndex + 1, Rows.begin() + seq->LastRowIndex - 1,
               [&](const Row &r) { return std::tie(r.Address.SectionIndex, r.Address.Address) <= key; }) -
           1;
  }
  return nullptr;
}

// sys::path::is_absolute in posix style, or in windows style, which needs a
// root name before the separator: a network name, "C:" or a component "...:".
static bool isAbsolute(string_view p, bool windows) {
  auto sep = [&](char c) { return c == '/' || (windows && c == '\\'); };
  if (p.size() > 2 && sep(p[0]) && p[1] == p[0] && !sep(p[2]))
    return p.find_first_of(windows ? "\\/" : "/", 2) != string_view::npos;
  if (!windows)
    return p.starts_with('/');
  size_t i = p.size() >= 2 && isalpha(u8(p[0])) && p[1] == ':' ? 2 : p.find_first_of("\\/");
  return i != 0 && i < p.size() && p[i - 1] == ':' && sep(p[i]);
}

// The file name is FileLineInfoKind::AbsoluteFilePath without a compilation
// directory.
std::optional<DILineInfo> DWARFDebugLine::LineTable::getLineInfo(u64 fileIndex, u32 line) const {
  if (!hasFileAtIndex(fileIndex))
    return std::nullopt;
  const bool isV5 = FormParams.Version >= 5;
  const FileNameEntry &entry = FileNames[isV5 ? fileIndex : fileIndex - 1];
  const char *e = entry.Name.getAsCString();
  if (!e)
    return std::nullopt;
  string_view fileName = e;
  if (isAbsolute(fileName, false) || isAbsolute(fileName, true))
    return DILineInfo{str(fileName), line};
  // sys::path::append of the include directory and the name, posix style.
  u64 dirIdx = isV5 ? entry.DirIdx : entry.DirIdx - 1;
  string path = dirIdx < IncludeDirectories.size() ? toString(IncludeDirectories[dirIdx], "") : "";
  if (!path.empty() && path.back() == '/')
    fileName = fileName.substr(fileName.find_first_not_of('/'));
  else if (!path.empty() && !fileName.starts_with('/'))
    path += '/';
  path.append(fileName.data(), fileName.size());
  return DILineInfo{path, line};
}

// DWARFContext

const std::vector<DWARFUnit *> &DWARFContext::compile_units() {
  // As long as no unit was found, LLVM parses again and warns again.
  if (NormalUnits.empty()) {
    // DWARFUnitVector::addUnitsImpl: a header that fails to parse ends the
    // section.
    DWARFDataExtractor data(DObj, DObj.infoSection, 0);
    u64 offset = 0;
    while (data.isValidOffset(offset)) {
      DWARFUnit u;
      u.Context = this;
      u.Offset = offset;
      if (Error e = u.extract(data)) {
        warn(std::move(e.msg));
        break;
      }
      NormalUnits.push_back(u);
      if (u.getNextUnitOffset() <= offset)
        break;
      offset = u.getNextUnitOffset();
    }
    for (DWARFUnit &u : NormalUnits)
      if (!u.isTypeUnit())
        CompileUnits.push_back(&u);
  }
  return CompileUnits;
}

const DWARFAbbreviationDeclarationSet *DWARFContext::getAbbreviationDeclarationSet(u64 offset, FormParams params) {
  auto [it, inserted] = AbbrDeclSets.try_emplace({offset, params.Version, params.AddrSize, params.Format});
  if (inserted && offset < DObj.abbrevSection.size()) {
    auto *set = new DWARFAbbreviationDeclarationSet;
    if (set->extract(DWARFDataExtractor(DObj.abbrevSection, isBigEndian(DObj.file.data)), offset, params))
      it->second = set;
  }
  return it->second;
}

const DWARFDebugLine::LineTable *DWARFContext::getLineTableForUnit(DWARFUnit *u, Error &err) {
  err = Error::success();
  DWARFDie unitDie = u->getUnitDIE();
  if (!unitDie)
    return nullptr;
  std::optional<u64> offset = toSectionOffset(unitDie.find(DW_AT_stmt_list));
  if (!offset || *offset >= DObj.lineSection.Data.size())
    return nullptr;
  auto [it, inserted] = LineTables.try_emplace(*offset);
  if (inserted) {
    DWARFDataExtractor data(DObj, DObj.lineSection, u->FormParams.AddrSize);
    if ((err = it->second.parse(data, *offset, *this, u, diags)))
      return nullptr;
  }
  return &it->second;
}

// .gdb_index

std::vector<CuEntry> dwarf::readCuList(DWARFContext &dwarf) {
  std::vector<CuEntry> ret;
  for (DWARFUnit *cu : dwarf.compile_units())
    ret.push_back({cu->Offset, cu->Length + 4});
  return ret;
}

Error dwarf::readAddressAreas(DWARFContext &dwarf, std::vector<AddressEntry> &areas) {
  u32 cuIdx = 0;
  std::vector<DWARFAddressRange> ranges;
  for (DWARFUnit *cu : dwarf.compile_units()) {
    Error e = cu->tryExtractDIEsIfNeeded(false);
    ranges.clear();
    if (!e)
      e = cu->collectAddressRanges(ranges);
    if (e) {
      areas.clear();
      return e;
    }
    for (const DWARFAddressRange &r : ranges)
      if (r.SectionIndex != UndefSection && r.LowPC != r.HighPC)
        areas.push_back({r.SectionIndex, r.LowPC, r.HighPC, cuIdx});
    ++cuIdx;
  }
  return Error::success();
}

void dwarf::parsePubTable(const DWARFDataExtractor &data, std::vector<PubTableEntry> &entries, Diags &recoverable) {
  u64 offset = 0;
  while (data.isValidOffset(offset)) {
    const string prefix = format("name lookup table at offset 0x%" PRIx64, offset);
    u64 pos = offset;
    DataError err;
    auto [length, dwarfFormat] = data.getInitialLength(&pos, &err);
    if (err) {
      report(recoverable, prefix + " parsing failed: " + err.message());
      return;
    }

    offset = pos + length;
    DWARFDataExtractor setData(data, offset);
    const unsigned offsetSize = getDwarfOffsetByteSize(dwarfFormat);
    setData.getU16(&pos, &err); // version
    const u64 cuOffset = setData.getRelocatedValue(offsetSize, &pos, nullptr, &err);
    setData.getUnsigned(&pos, offsetSize, &err); // the unit's size
    if (err) {
      report(recoverable, prefix + " does not have a complete header: " + err.message());
      continue;
    }

    while (setData.getUnsigned(&pos, offsetSize, &err) != 0) {
      u8 descriptor = setData.getU8(&pos, &err) & 0xf0;
      string_view name = setData.getCStrRef(&pos, &err);
      if (!err)
        entries.push_back({name, cuOffset, 0, descriptor});
    }
    if (err)
      report(recoverable, prefix + " parsing failed: " + err.message());
    else if (pos != offset)
      report(recoverable,
             prefix + format(" has a terminator at offset 0x%" PRIx64 " before the expected end at 0x%" PRIx64,
                             pos - offsetSize, offset - offsetSize));
  }
}

// .debug_names

Error DWARFDebugNames::Header::extract(const DWARFDataExtractor &as, u64 *offset) {
  const string prefix = format("parsing .debug_names header at 0x%" PRIx64 ": ", *offset);
  DataError err;
  std::tie(UnitLength, Format) = as.getInitialLength(offset, &err);
  Version = as.getU16(offset, &err);
  as.getU16(offset, &err); // padding
  CompUnitCount = as.getU32(offset, &err);
  LocalTypeUnitCount = as.getU32(offset, &err);
  ForeignTypeUnitCount = as.getU32(offset, &err);
  BucketCount = as.getU32(offset, &err);
  NameCount = as.getU32(offset, &err);
  AbbrevTableSize = as.getU32(offset, &err);
  AugmentationStringSize = alignTo(u64(as.getU32(offset, &err)), 4);
  if (err)
    return Error(prefix + err.message());
  if (!as.isValidOffsetForDataOfSize(*offset, AugmentationStringSize))
    return Error(prefix + "cannot read header augmentation");
  AugmentationString = as.getData().substr(*offset, AugmentationStringSize);
  *offset += AugmentationStringSize;
  return Error::success();
}

DWARFDebugNames::DWARFDebugNamesOffsets dwarf::findDebugNamesOffsets(u64 endOfHeaderOffset,
                                                                     const DWARFDebugNames::Header &hdr) {
  u64 dwarfSize = getDwarfOffsetByteSize(hdr.Format);
  DWARFDebugNames::DWARFDebugNamesOffsets ret;
  ret.CUsBase = endOfHeaderOffset;
  ret.BucketsBase =
      ret.CUsBase + hdr.CompUnitCount * dwarfSize + hdr.LocalTypeUnitCount * dwarfSize + hdr.ForeignTypeUnitCount * 8;
  ret.HashesBase = ret.BucketsBase + hdr.BucketCount * 4;
  ret.StringOffsetsBase = ret.HashesBase + (hdr.BucketCount > 0 ? hdr.NameCount * 4 : 0);
  ret.EntryOffsetsBase = ret.StringOffsetsBase + hdr.NameCount * dwarfSize;
  ret.EntriesBase = ret.EntryOffsetsBase + hdr.NameCount * dwarfSize + hdr.AbbrevTableSize;
  return ret;
}

Error DWARFDebugNames::NameIndex::extract(const DWARFDataExtractor &as) {
  u64 endOfHeaderOffset = Base;
  if (Error e = Hdr.extract(as, &endOfHeaderOffset))
    return e;

  const unsigned sectionOffsetSize = getDwarfOffsetByteSize(Hdr.Format);
  Offsets = findDebugNamesOffsets(endOfHeaderOffset, Hdr);
  u64 offset = Offsets.EntryOffsetsBase + Hdr.NameCount * sectionOffsetSize;
  if (!as.isValidOffsetForDataOfSize(offset, Hdr.AbbrevTableSize))
    return Error("Section too small: cannot read abbreviations.");
  Offsets.EntriesBase = offset + Hdr.AbbrevTableSize;

  for (;;) {
    // extractAbbrev
    if (offset >= Offsets.EntriesBase)
      return Error("Incorrectly terminated abbreviation table.");
    Abbrev abbr;
    abbr.Code = as.getULEB128(&offset);
    if (abbr.Code == 0)
      return Error::success();
    abbr.Tag = Tag(u32(as.getULEB128(&offset)));
    // extractAttributeEncodings
    for (;;) {
      if (offset >= Offsets.EntriesBase)
        return Error("Incorrectly terminated abbreviation table.");
      u32 index = as.getULEB128(&offset);
      Form form = Form(u32(as.getULEB128(&offset)));
      if (index == 0 && form == 0)
        break;
      abbr.Attributes.push_back({index, form});
    }
    if (!AbbrevOfCode.try_emplace(abbr.Code, Abbrevs.size()).second)
      return Error("Duplicate abbreviation code.");
    Abbrevs.push_back(std::move(abbr));
  }
}

Error DWARFDebugNames::extract(const DWARFDataExtractor &as, std::vector<NameIndex> &indices) {
  u64 offset = 0;
  while (as.isValidOffset(offset)) {
    NameIndex next;
    next.Base = offset;
    if (Error e = next.extract(as))
      return e;
    offset += getUnitLengthFieldByteSize(next.Hdr.Format) + next.Hdr.UnitLength;
    indices.push_back(std::move(next));
  }
  return Error::success();
}

std::vector<FoundSection> dwarf::findSections(Ctx &ctx, std::initializer_list<string_view> names) {
  std::vector<std::vector<FoundSection>> foundIn(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    if (!file.shdrs)
      return;
    for (u32 shndx = 1; shndx < file.numShdrs; ++shndx) {
      const string_view name = file.shstrtab + file.shdrs[shndx].name;
      if (!name.starts_with(".debug_"))
        continue;
      const u32 secIndex = file.secIdx[shndx];
      if (secIndex < firstSec || file.state[secIndex].load(relaxed) & Discarded ||
          file.secs[secIndex].osec == OStripped)
        continue;
      const auto it = std::find(names.begin(), names.end(), name);
      if (it != names.end())
        foundIn[pos].push_back({&file, secIndex, u32(it - names.begin())});
    }
  });

  std::vector<FoundSection> all;
  for (const std::vector<FoundSection> &found : foundIn)
    all.insert(all.end(), found.begin(), found.end());
  return all;
}

void dwarf::dropSection(const FoundSection &found) {
  ObjFile &file = *found.file;
  file.state[found.secIndex].store(0, relaxed);
  for (Dependent dependent : dependentsOf(file, found.secIndex))
    file.state[dependent.sec].store(0, relaxed);
}

// DWARFCache

DWARFCache::DWARFCache(Ctx &ctx, const ObjFile &file, Diags &diags) : object(ctx, file), context(object, diags) {
  for (DWARFUnit *cu : context.compile_units()) {
    Error err;
    const DWARFDebugLine::LineTable *lt = context.getLineTableForUnit(cu, err);
    if (err)
      report(diags, std::move(err.msg));
    if (!lt)
      continue;
    lineTables.push_back(lt);

    // Loop over variable records and insert them to variableLoc.
    cu->forEachDie([&](const DWARFDie &die) {
      if (!die.AbbrevDecl || die.AbbrevDecl->Tag != DW_TAG_variable)
        return;
      // Skip local variables: only non-local symbols can fail to link.
      if (!toUnsigned(die.find(DW_AT_external), 0))
        return;
      unsigned file = toUnsigned(die.find(DW_AT_decl_file), 0);
      if (!lt->hasFileAtIndex(file))
        return;
      unsigned line = toUnsigned(die.find(DW_AT_decl_line), 0);
      // The linkage name tells apart variables of different namespaces.
      string_view name = toString(die.find(DW_AT_linkage_name), toString(die.find(DW_AT_name), ""));
      if (!name.empty())
        variableLoc.try_emplace(name, VarLoc{lt, file, line});
    });
  }
}

std::optional<DILineInfo> DWARFCache::getVariableLoc(string_view name) {
  auto it = variableLoc.find(name);
  if (it == variableLoc.end())
    return std::nullopt;
  return it->second.lt->getLineInfo(it->second.file, it->second.line);
}

std::optional<DILineInfo> DWARFCache::getDILineInfo(u64 offset, u64 sectionIndex) {
  for (const DWARFDebugLine::LineTable *lt : lineTables)
    if (const DWARFDebugLine::Row *row = lt->lookupAddress({offset, sectionIndex}))
      if (auto info = lt->getLineInfo(row->File, row->Line))
        return info;
  return std::nullopt;
}
