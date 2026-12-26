// DWARF as far as the messages of the linker need it: a port of parts of llvm/lib/DebugInfo/DWARF. Classes and
// functions keep their LLVM names; errors carry LLVM's message text.
#pragma once
#include "Link.h"
#include <array>
#include <map>
#include <optional>

namespace yauld {
namespace dwarf {
// Decodes at p without reading at or past end. *n receives the bytes read and, on failure only, *error a static
// message; the result is then 0.
inline void appendULEB(string &s, u64 value) {
  for (; value >= 0x80; value >>= 7)
    s += char(value | 0x80);
  s += char(value);
}

inline u64 decodeULEB128(const u8 *p, unsigned *n, const u8 *end, const char **error) {
  if (likely(p != end && *p < 128)) {
    *n = 1;
    return *p;
  }
  const u8 *origP = p;
  u64 value = 0;
  unsigned shift = 0;
  do {
    if (unlikely(p == end)) {
      *error = "malformed uleb128, extends past end";
      value = 0;
      break;
    }
    u64 slice = *p & 0x7f;
    if (unlikely(shift >= 63) && ((shift == 63 && (slice << shift >> shift) != slice) || (shift > 63 && slice != 0))) {
      *error = "uleb128 too big for uint64";
      value = 0;
      break;
    }
    // From shift 64 on, the bytes were checked above to be zero extension.
    if (likely(shift < 64))
      value += slice << shift;
    shift += 7;
  } while (*p++ >= 128);
  *n = unsigned(p - origP);
  return value;
}

inline i64 decodeSLEB128(const u8 *p, unsigned *n, const u8 *end, const char **error) {
  const u8 *origP = p;
  u64 value = 0;
  unsigned shift = 0;
  u8 byte;
  do {
    if (unlikely(p == end)) {
      *error = "malformed sleb128, extends past end";
      *n = unsigned(p - origP);
      return 0;
    }
    byte = *p;
    u64 slice = byte & 0x7f;
    if (unlikely(shift >= 63) &&
        ((shift == 63 && slice != 0 && slice != 0x7f) || (shift > 63 && slice != (i64(value) < 0 ? 0x7f : 0x00)))) {
      *error = "sleb128 too big for int64";
      *n = unsigned(p - origP);
      return 0;
    }
    // From shift 64 on, the bytes were checked above to be sign extension.
    if (likely(shift < 64))
      value |= slice << shift;
    shift += 7;
    ++p;
  } while (byte >= 128);
  if (shift < 64 && (byte & 0x40))
    value |= UINT64_MAX << shift;
  *n = unsigned(p - origP);
  return i64(value);
}

// printf into a string.
__attribute__((format(printf, 1, 2))) string format(const char *fmt, ...);

// The error of a failed read; formatted only when reported.
struct DataError {
  enum Kind : u8 { None, UnexpectedEnd, BeyondEnd, NoNullTerminator, BadLEB128, ReservedLength };
  Kind kind = None;
  u64 a = 0, b = 0, c = 0;
  const char *s = nullptr;
  explicit operator bool() const { return kind != None; }
  string message() const;
};

// A failed read returns 0, leaves the offset alone and sets *err; a read with *err already set does nothing.
class DataExtractor {
protected:
  string_view Data;
  bool IsBigEndian;

public:
  DataExtractor(string_view data, bool isBigEndian) : Data(data), IsBigEndian(isBigEndian) {}
  string_view getData() const { return Data; }
  size_t size() const { return Data.size(); }
  bool isValidOffset(u64 offset) const { return Data.size() > offset; }
  bool isValidOffsetForDataOfSize(u64 offset, u64 length) const {
    return offset + length >= offset && isValidOffset(offset + length - 1);
  }

  bool prepareRead(u64 offset, u64 size, DataError *err) const {
    if (likely(isValidOffsetForDataOfSize(offset, size)))
      return true;
    if (err) {
      if (offset <= Data.size())
        *err = {DataError::UnexpectedEnd, Data.size(), offset, offset + size};
      else
        *err = {DataError::BeyondEnd, offset, Data.size()};
    }
    return false;
  }
  template <class T> T getU(u64 *off, DataError *err) const {
    T val = 0;
    if ((err && *err) || !prepareRead(*off, sizeof(T), err))
      return val;
    val = read<T>(Data.data() + *off, IsBigEndian);
    *off += sizeof(T);
    return val;
  }
  u8 getU8(u64 *off, DataError *err = nullptr) const { return getU<u8>(off, err); }
  u16 getU16(u64 *off, DataError *err = nullptr) const { return getU<u16>(off, err); }
  u32 getU32(u64 *off, DataError *err = nullptr) const { return getU<u32>(off, err); }
  u64 getU64(u64 *off, DataError *err = nullptr) const { return getU<u64>(off, err); }
  u64 getUnsigned(u64 *off, u32 byteSize, DataError *err = nullptr) const {
    u64 val = 0;
    if ((err && *err) || !prepareRead(*off, byteSize, err))
      return val;
    val = readSized(Data.data() + *off, std::min<u32>(byteSize, 8), IsBigEndian);
    *off += byteSize;
    return val;
  }
  template <class T>
  T getLEB128(u64 *off, DataError *err, T (*decode)(const u8 *, unsigned *, const u8 *, const char **)) const {
    if (err && *err)
      return 0;
    auto *begin = reinterpret_cast<const u8 *>(Data.data());
    const char *error = nullptr;
    unsigned n = 0;
    T v = decode(begin + std::min<u64>(*off, Data.size()), &n, begin + Data.size(), &error);
    if (unlikely(error)) {
      if (err)
        *err = {DataError::BadLEB128, *off, 0, 0, error};
      return 0;
    }
    *off += n;
    return v;
  }
  u64 getULEB128(u64 *off, DataError *err = nullptr) const { return getLEB128<u64>(off, err, decodeULEB128); }
  i64 getSLEB128(u64 *off, DataError *err = nullptr) const { return getLEB128<i64>(off, err, decodeSLEB128); }
  string_view getCStrRef(u64 *off, DataError *err = nullptr) const;
  const char *getCStr(u64 *off, DataError *err = nullptr) const { return getCStrRef(off, err).data(); }
  string_view getBytes(u64 *off, u64 length, DataError *err = nullptr) const;
  void skip(u64 *off, u64 length, DataError *err) const {
    if (!*err && prepareRead(*off, length, err))
      *off += length;
  }
};

enum Tag : u16 { DW_TAG_null = 0, DW_TAG_variable = 0x34 };
enum Attribute : u16 {
  DW_AT_name = 0x03,
  DW_AT_stmt_list = 0x10,
  DW_AT_low_pc = 0x11,
  DW_AT_high_pc = 0x12,
  DW_AT_decl_file = 0x3a,
  DW_AT_decl_line = 0x3b,
  DW_AT_external = 0x3f,
  DW_AT_entry_pc = 0x52,
  DW_AT_ranges = 0x55,
  DW_AT_linkage_name = 0x6e,
  DW_AT_str_offsets_base = 0x72,
  DW_AT_addr_base = 0x73,
  DW_AT_rnglists_base = 0x74,
  DW_AT_GNU_addr_base = 0x2133
};
enum : u32 { DW_IDX_compile_unit = 1, DW_IDX_parent = 4 };
enum Form : u16 {
  DW_FORM_addr = 0x01,
  DW_FORM_block2 = 0x03,
  DW_FORM_block4 = 0x04,
  DW_FORM_data2 = 0x05,
  DW_FORM_data4 = 0x06,
  DW_FORM_data8 = 0x07,
  DW_FORM_string = 0x08,
  DW_FORM_block = 0x09,
  DW_FORM_block1 = 0x0a,
  DW_FORM_data1 = 0x0b,
  DW_FORM_flag = 0x0c,
  DW_FORM_sdata = 0x0d,
  DW_FORM_strp = 0x0e,
  DW_FORM_udata = 0x0f,
  DW_FORM_ref_addr = 0x10,
  DW_FORM_ref1 = 0x11,
  DW_FORM_ref2 = 0x12,
  DW_FORM_ref4 = 0x13,
  DW_FORM_ref8 = 0x14,
  DW_FORM_ref_udata = 0x15,
  DW_FORM_indirect = 0x16,
  DW_FORM_sec_offset = 0x17,
  DW_FORM_exprloc = 0x18,
  DW_FORM_flag_present = 0x19,
  DW_FORM_strx = 0x1a,
  DW_FORM_addrx = 0x1b,
  DW_FORM_ref_sup4 = 0x1c,
  DW_FORM_strp_sup = 0x1d,
  DW_FORM_data16 = 0x1e,
  DW_FORM_line_strp = 0x1f,
  DW_FORM_ref_sig8 = 0x20,
  DW_FORM_implicit_const = 0x21,
  DW_FORM_loclistx = 0x22,
  DW_FORM_rnglistx = 0x23,
  DW_FORM_ref_sup8 = 0x24,
  DW_FORM_strx1 = 0x25,
  DW_FORM_strx2 = 0x26,
  DW_FORM_strx3 = 0x27,
  DW_FORM_strx4 = 0x28,
  DW_FORM_addrx1 = 0x29,
  DW_FORM_addrx2 = 0x2a,
  DW_FORM_addrx3 = 0x2b,
  DW_FORM_addrx4 = 0x2c,
  DW_FORM_GNU_addr_index = 0x1f01,
  DW_FORM_GNU_str_index = 0x1f02,
  DW_FORM_GNU_ref_alt = 0x1f20,
  DW_FORM_GNU_strp_alt = 0x1f21,
  DW_FORM_LLVM_addrx_offset = 0x2001
};
enum UnitType : u8 {
  DW_UT_compile = 0x01,
  DW_UT_type = 0x02,
  DW_UT_skeleton = 0x04,
  DW_UT_split_compile = 0x05,
  DW_UT_split_type = 0x06
};
enum DwarfFormat : u8 { DWARF32, DWARF64 };

constexpr u64 DW_LENGTH_lo_reserved = 0xfffffff0;
constexpr u64 DW_LENGTH_DWARF64 = 0xffffffff;

inline u8 getDwarfOffsetByteSize(DwarfFormat f) { return f == DWARF64 ? 8 : 4; }
inline u8 getUnitLengthFieldByteSize(DwarfFormat f) { return f == DWARF64 ? 12 : 4; }
inline u64 computeTombstoneAddress(u8 addressByteSize) { return UINT64_MAX >> (8 - addressByteSize) * 8; }

struct FormParams {
  u16 Version = 0;
  u8 AddrSize = 0;
  DwarfFormat Format = DWARF32;
  u8 getRefAddrByteSize() const { return Version == 2 ? AddrSize : getDwarfOffsetByteSize(); }
  u8 getDwarfOffsetByteSize() const { return dwarf::getDwarfOffsetByteSize(Format); }
  explicit operator bool() const { return Version && AddrSize; }
};

std::optional<u8> getFixedFormByteSize(Form form, FormParams params);

// llvm::Error as a value: empty is success.
struct Error {
  string msg;
  Error() = default;
  explicit Error(string m) : msg(std::move(m)) {}
  explicit operator bool() const { return !msg.empty(); }
  static Error success() { return {}; }
};

// One call of an LLVM error handler, in call order.
struct Diag {
  enum Kind : u8 {
    Warning,          // DWARFContext::getWarningHandler()
    RecoverableError, // DWARFContext::getRecoverableErrorHandler()
    Report,           // the handler the lld call site passes as an argument
  };
  Kind kind;
  string msg;
};
using Diags = std::vector<Diag>;

constexpr u64 UndefSection = UINT64_MAX;
struct SectionedAddress {
  u64 Address = 0;
  u64 SectionIndex = UndefSection;
};

struct DWARFAddressRange {
  u64 LowPC, HighPC, SectionIndex;
};

struct DWARFSection {
  string_view Data;
  const Sec *sec = nullptr;
};

struct RelocAddrEntry {
  u64 SectionIndex = 0;
  u64 Value = 0;
};

// The DWARF sections of one object file. Of several sections with one name the last is read; .debug_info in a group
// never is.
struct DWARFObject {
  Ctx &ctx;
  const ObjFile &file;
  DWARFObject(Ctx &ctx, const ObjFile &file);
  DWARFSection infoSection, lineSection, strOffsetsSection, addrSection, rangesSection, rnglistsSection,
      gnuPubnamesSection, gnuPubtypesSection, namesSection;
  string_view abbrevSection, lineStrSection, strSection;
  // Fills `out` and returns true if a relocation applies at offset `pos`.
  bool find(const DWARFSection &sec, u64 pos, RelocAddrEntry &out) const;
};

// llvm::DWARFDataExtractor.
class DWARFDataExtractor : public DataExtractor {
  const DWARFObject *Obj = nullptr;
  const DWARFSection *Section = nullptr;
  u8 AddressSize = 0;

public:
  DWARFDataExtractor(string_view data, bool isBigEndian) : DataExtractor(data, isBigEndian) {}
  DWARFDataExtractor(const DWARFObject &obj, const DWARFSection &sec, u8 addressSize)
      : DataExtractor(sec.Data, isBigEndian(obj.file.data)), Obj(&obj), Section(&sec), AddressSize(addressSize) {}
  // Truncating constructor.
  DWARFDataExtractor(const DWARFDataExtractor &other, size_t length) : DWARFDataExtractor(other) {
    Data = Data.substr(0, length);
  }

  u8 getAddressSize() const { return AddressSize; }
  void setAddressSize(u8 size) { AddressSize = size; }

  // Reads a value and applies the relocation at its offset, if there is one.
  u64 getRelocatedValue(u32 size, u64 *off, u64 *sectionIndex = nullptr, DataError *err = nullptr) const;
  u64 getRelocatedAddress(u64 *off, u64 *sectionIndex = nullptr, DataError *err = nullptr) const {
    return getRelocatedValue(AddressSize, off, sectionIndex, err);
  }
  // On an error returns {0, DWARF32} and leaves the offset unchanged.
  std::pair<u64, dwarf::DwarfFormat> getInitialLength(u64 *off, DataError *err) const;
};

class DWARFContext;
class DWARFUnit;

class DWARFFormValue {
public:
  dwarf::Form Form = dwarf::Form(0);
  union {
    u64 uval = 0;
    i64 sval;
    const char *cstr;
  };
  const u8 *data = nullptr;
  u64 SectionIndex = UndefSection; // of DW_FORM_addr
  const DWARFContext *C = nullptr;
  const DWARFUnit *U = nullptr;

  DWARFFormValue(dwarf::Form f = dwarf::Form(0)) : Form(f) {}
  DWARFFormValue(const char *s) : Form(dwarf::DW_FORM_string), cstr(s) {}
  static bool skipValue(dwarf::Form form, const DWARFDataExtractor &data, u64 *offsetPtr, dwarf::FormParams params);
  bool extractValue(const DWARFDataExtractor &data, u64 *offsetPtr, dwarf::FormParams fp, const DWARFContext *ctx,
                    const DWARFUnit *cu);
  std::optional<SectionedAddress> getAsSectionedAddress() const;
  std::optional<u64> getAsSectionOffset() const;
  std::optional<u64> getAsUnsignedConstant() const;
  // Null where LLVM returns an error.
  const char *getAsCString() const;
};

const char *toString(const std::optional<DWARFFormValue> &v, const char *dflt);
inline u64 toUnsigned(const std::optional<DWARFFormValue> &v, u64 dflt) {
  return (v ? v->getAsUnsignedConstant() : std::nullopt).value_or(dflt);
}
inline std::optional<SectionedAddress> toSectionedAddress(const std::optional<DWARFFormValue> &v) {
  return v ? v->getAsSectionedAddress() : std::nullopt;
}
inline std::optional<u64> toSectionOffset(const std::optional<DWARFFormValue> &v) {
  return v ? v->getAsSectionOffset() : std::nullopt;
}

struct DWARFAbbreviationDeclaration {
  struct AttributeSpec {
    dwarf::Attribute Attr;
    dwarf::Form Form;
    // -1 if the size depends on the value.
    i8 ByteSize;
    i64 ImplicitConst;
  };
  u32 Code;
  dwarf::Tag Tag;
  u8 CodeByteSize;
  bool HasChildren, HasFixedAttributeSize = true;
  u32 FixedAttributeSize = 0;
  std::vector<AttributeSpec> AttributeSpecs;
};

// An abbreviation table with the form sizes of units with the same FormParams.
struct DWARFAbbreviationDeclarationSet {
  // The first code if the codes are consecutive, UINT32_MAX otherwise.
  u32 FirstAbbrCode = 0;
  std::vector<DWARFAbbreviationDeclaration> Decls;

  // Reads the set at `offset`; false if it is malformed.
  bool extract(const DWARFDataExtractor &data, u64 offset, dwarf::FormParams params);
  const DWARFAbbreviationDeclaration *getAbbreviationDeclaration(u32 abbrCode) const {
    if (likely(FirstAbbrCode != UINT32_MAX)) {
      if (abbrCode < FirstAbbrCode || abbrCode >= FirstAbbrCode + Decls.size())
        return nullptr;
      return &Decls[abbrCode - FirstAbbrCode];
    }
    for (const DWARFAbbreviationDeclaration &d : Decls)
      if (d.Code == abbrCode)
        return &d;
    return nullptr;
  }
  string getCodeRange() const;
};

struct DWARFUnitHeader {
  u64 Offset = 0, Length = 0, AbbrOffset = 0;
  dwarf::FormParams FormParams;
  u8 UnitType = 0, Size = 0;

  // Reads the header at Offset.
  Error extract(const DWARFDataExtractor &debugInfo);
  bool isTypeUnit() const { return UnitType == dwarf::DW_UT_type || UnitType == dwarf::DW_UT_split_type; }
  u64 getNextUnitOffset() const { return Offset + Length + dwarf::getUnitLengthFieldByteSize(FormParams.Format); }
};

struct DWARFDie {
  DWARFUnit *U = nullptr;
  u64 Offset = 0;
  // Null for a null DIE.
  const DWARFAbbreviationDeclaration *AbbrevDecl = nullptr;

  explicit operator bool() const { return U; }
  std::optional<DWARFFormValue> find(dwarf::Attribute attr) const;
};

class DWARFUnit : public DWARFUnitHeader {
  mutable const DWARFAbbreviationDeclarationSet *Abbrevs = nullptr;
  std::optional<u64> AddrOffsetSectionBase, StrOffsetsBase;
  // The base of DW_FORM_rnglistx, or of DW_AT_ranges before DWARF v5.
  u64 RangeSectionBase = 0;
  // DieArray.size() and DieArray[0] of LLVM's unit; the DIEs are not kept.
  u32 NumDies = 0;
  const DWARFAbbreviationDeclaration *UnitDieAbbrev = nullptr;

  template <class V> u32 extractDIEsToVector(bool appendCUDie, bool appendNonCUDies, bool warn, V &&visit);
  Error extractRangeList(u64 offset, std::optional<SectionedAddress> baseAddr,
                         std::vector<DWARFAddressRange> &ranges) const;
  Error extractRnglist(u64 offset, std::optional<SectionedAddress> baseAddr,
                       std::vector<DWARFAddressRange> &ranges) const;

public:
  DWARFContext *Context = nullptr;

  DWARFDataExtractor getDebugInfoExtractor() const;
  const DWARFAbbreviationDeclarationSet *getAbbreviations() const;

  // Walks the DIEs without keeping them; a malformed DIE ends the walk with a Diag::Warning.
  Error tryExtractDIEsIfNeeded(bool cuDieOnly);
  void extractDIEsIfNeeded(bool cuDieOnly);
  DWARFDie getUnitDIE();
  // Calls visit(DWARFDie) for each DIE of dies(), null entries included.
  template <class V> void forEachDie(V &&visit);
  std::optional<SectionedAddress> getAddrOffsetSectionItem(u32 index) const;
  // False where LLVM returns an error.
  bool getStringOffsetSectionItem(u32 index, u64 &result) const;
  // Appends the ranges of the unit DIE: low_pc/high_pc, else DW_AT_ranges.
  Error collectAddressRanges(std::vector<DWARFAddressRange> &ranges);
};

struct DILineInfo {
  string FileName;
  u32 Line;
};

struct DWARFDebugLine {
  struct FileNameEntry {
    DWARFFormValue Name;
    u64 DirIdx = 0;
  };

  // The registers lld reads, and OpIndex for the address advance.
  struct Row {
    SectionedAddress Address;
    u32 Line = 1;
    u16 File = 1;
    u8 OpIndex = 0;
    bool EndSequence = false;
  };

  struct Sequence {
    u64 LowPC, HighPC, SectionIndex;
    u32 FirstRowIndex, LastRowIndex;
  };

  class LineTable {
    // Leaves the offset at the line number program.
    Error parsePrologue(DWARFDataExtractor debugLineData, u64 *offsetPtr, const DWARFContext &ctx, const DWARFUnit *u,
                        Diags &recoverable);

  public:
    u64 TotalLength = 0;
    dwarf::FormParams FormParams;
    u8 MinInstLength = 0, MaxOpsPerInst = 0;
    i8 LineBase = 0;
    u8 LineRange = 0, OpcodeBase = 0;
    std::vector<u8> StandardOpcodeLengths;
    std::vector<DWARFFormValue> IncludeDirectories;
    std::vector<FileNameEntry> FileNames;
    // In program order, as llvm-dwarfdump prints them.
    std::vector<Row> Rows;
    // Sorted by (SectionIndex, HighPC).
    std::vector<Sequence> Sequences;

    // Recoverable problems go to `recoverable` as Diag::Report.
    Error parse(const DWARFDataExtractor &debugLineData, u64 offset, const DWARFContext &ctx, const DWARFUnit *u,
                Diags &recoverable);
    // The row that covers the address, or null.
    const Row *lookupAddress(SectionedAddress address) const;
    bool hasFileAtIndex(u64 fileIndex) const;
    std::optional<DILineInfo> getLineInfo(u64 fileIndex, u32 line) const;
  };
};

// The units, abbreviations and line tables of one object file. Diagnostics go to `diags` in call order.
class DWARFContext {
  const DWARFObject &DObj;
  Diags &diags;
  // By offset, version, address size and format; null for a malformed set.
  std::map<std::array<u64, 4>, const DWARFAbbreviationDeclarationSet *> AbbrDeclSets;
  std::vector<DWARFUnit> NormalUnits;
  std::vector<DWARFUnit *> CompileUnits;
  // By offset; a table that fails to parse stays, as in LLVM.
  std::map<u64, DWARFDebugLine::LineTable> LineTables;

public:
  DWARFContext(const DWARFObject &obj, Diags &diags) : DObj(obj), diags(diags) {}
  DWARFContext(const DWARFContext &) = delete;
  const DWARFObject &getDWARFObj() const { return DObj; }
  void warn(string msg) { diags.push_back({Diag::Warning, std::move(msg)}); }
  void recoverableError(string msg) { diags.push_back({Diag::RecoverableError, std::move(msg)}); }

  const DWARFAbbreviationDeclarationSet *getAbbreviationDeclarationSet(u64 offset, dwarf::FormParams params);
  // The units of .debug_info that are not type units, in section order.
  const std::vector<DWARFUnit *> &compile_units();
  // Null if the unit has no line table; `err` is the error LLVM returns.
  const DWARFDebugLine::LineTable *getLineTableForUnit(DWARFUnit *u, Error &err);
};

struct CuEntry {
  u64 cuOffset, cuLength;
};
std::vector<CuEntry> readCuList(DWARFContext &dwarf);
struct AddressEntry {
  u64 sectionIndex, lowAddress, highAddress;
  u32 cuIndex;
};
// On an error `areas` is empty. Ranges without a section or with zero size are skipped.
Error readAddressAreas(DWARFContext &dwarf, std::vector<AddressEntry> &areas);

// An entry of .debug_gnu_pubnames or .debug_gnu_pubtypes.
struct PubTableEntry {
  string_view Name;
  u64 CuOffset; // of the unit in .debug_info
  u32 Hash;     // for the caller
  u8 Descriptor;
};
// Appends to `entries`; problems go to `recoverable` as Report.
void parsePubTable(const DWARFDataExtractor &data, std::vector<PubTableEntry> &entries, Diags &recoverable);

struct DWARFDebugNames {
  struct Header {
    u64 UnitLength;
    DwarfFormat Format;
    u16 Version;
    u32 CompUnitCount, LocalTypeUnitCount, ForeignTypeUnitCount, BucketCount, NameCount, AbbrevTableSize,
        AugmentationStringSize;
    string_view AugmentationString;
    Error extract(const DWARFDataExtractor &as, u64 *offset);
  };
  struct AttributeEncoding {
    u32 Index;
    dwarf::Form Form;
  };
  struct Abbrev {
    u32 Code;
    dwarf::Tag Tag;
    std::vector<AttributeEncoding> Attributes;
    u32 MergedCode = 0; // in the output
  };
  struct DWARFDebugNamesOffsets {
    u64 CUsBase, BucketsBase, HashesBase, StringOffsetsBase, EntryOffsetsBase, EntriesBase;
  };
  struct NameIndex {
    Header Hdr;
    u64 Base = 0;
    DWARFDebugNamesOffsets Offsets;
    std::vector<Abbrev> Abbrevs;
    DenseMap<u32, u32> AbbrevOfCode;
    Error extract(const DWARFDataExtractor &as);
  };

  // The indexes before a malformed one stay in `indices`.
  static Error extract(const DWARFDataExtractor &as, std::vector<NameIndex> &indices);
};
DWARFDebugNames::DWARFDebugNamesOffsets findDebugNamesOffsets(u64 endOfHeaderOffset,
                                                              const DWARFDebugNames::Header &hdr);

struct FoundSection {
  ObjFile *file;
  u32 secIndex;
  u32 nameIndex; // in the `names` of findSections()
};
// Returns the input sections with one of the names, except for those in discarded groups and those that --strip-debug
// removes.
std::vector<FoundSection> findSections(Ctx &ctx, std::initializer_list<string_view> names);
// Leaves the section, and with --emit-relocs its relocations, out of the output.
void dropSection(const FoundSection &found);

// The source locations of one object file.
class DWARFCache {
  struct VarLoc {
    const DWARFDebugLine::LineTable *lt;
    unsigned file, line;
  };
  DWARFObject object;
  DWARFContext context;
  std::vector<const DWARFDebugLine::LineTable *> lineTables;
  DenseMap<string_view, VarLoc> variableLoc;

public:
  // Line table problems are Diag::Report: lld warns with the bare message, once per line. The others get the file name.
  DWARFCache(Ctx &ctx, const ObjFile &file, Diags &diags);
  std::optional<DILineInfo> getDILineInfo(u64 offset, u64 sectionIndex);
  std::optional<DILineInfo> getVariableLoc(string_view name);
};
} // namespace dwarf
} // namespace yauld
