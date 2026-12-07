/* Owned UPX fixture layout: keep .dynamic in the writable PT_LOAD so the
 * legacy MIPS UPX producer retains its patched DT_INIT wrapper. */
PHDRS {
  text PT_LOAD FILEHDR PHDRS FLAGS(5);
  data PT_LOAD FLAGS(6);
  dynamic PT_DYNAMIC FLAGS(6);
  abiflags 0x70000003 FLAGS(4);
  reginfo 0x70000000 FLAGS(4);
  stack PT_GNU_STACK FLAGS(6);
}
SECTIONS {
  . = SIZEOF_HEADERS;
  .MIPS.abiflags : { *(.MIPS.abiflags) } :text :abiflags
  .reginfo : { *(.reginfo) } :text :reginfo
  .hash : { *(.hash) } :text
  .dynsym : { *(.dynsym) } :text
  .dynstr : { *(.dynstr) } :text
  .rel.dyn : { *(.rel.dyn) } :text
  .text : { *(.text .text.*) *(.MIPS.stubs) } :text
  .rodata : { *(.rodata .rodata.*) } :text
  . = ALIGN(0x1000);
  .dynamic : { *(.dynamic) } :data :dynamic
  .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array)) } :data
  .data : { *(.data .data.*) } :data
  . = ALIGN(16);
  _gp = . + 0x7ff0;
  .got : { *(.got) } :data
  .bss : { *(.bss .bss.*) *(COMMON) } :data
}
