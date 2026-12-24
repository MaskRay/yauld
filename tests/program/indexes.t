/* The indexes of the linker share an output section with other data. */
SECTIONS { .indexes : { BYTE(1) *(.debug_names) . += 5; *(.gdb_index) LONG(2) } } INSERT AFTER .debug_str;
