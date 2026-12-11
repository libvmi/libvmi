//
// Created by kvmi on 9/6/23.
//

#ifndef LIBVMI_XNU_H
#define LIBVMI_XNU_H

#include "private.h"


#define    LC_SEGMENT_64    0x19
#define LC_SEGMENT_KERNEL       LC_SEGMENT_64



// https://github.com/apple-oss-distributions/xnu/tree/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/osfmk/mach/vm_param.h
#define PAGE_SIZE 0x1000

// https://github.com/apple-oss-distributions/xnu/blob/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/EXTERNAL_HEADERS/mach-o/loader.h#L54
#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_EXECUTE  0x2
#define MH_PIE      0x200000

/*
 * The kernel image is identity mapped: xnu is loaded below 4GB and runs at its physical
 * address plus VM_MIN_KERNEL_ADDRESS.
 * https://github.com/apple-oss-distributions/xnu/blob/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/osfmk/i386/pmap.h#L462
 */
#define XNU_VM_MIN_KERNEL_ADDRESS 0xFFFFFF8000000000ULL
#define XNU_ID_MAP_VTOP(va)       ((addr_t)(va) & 0xFFFFFFFFULL)

/* Link address of the kernel's __HIB segment (KERNEL_HIB_SECTION_BASE, -segaddr __HIB), which is not laid out with the others. */
#define XNU_HIB_SECTION_BASE      0xFFFFFF8000100000ULL
/* The kernel's __TEXT is linked with 2MB pages (-seg_page_size __TEXT 0x200000), so the next segment starts on a 2MB boundary. */
#define XNU_TEXT_SEG_PAGE_SIZE    0x200000ULL

/* The kernel is searched up to 1GB above its link address; it is slid by a multiple of 2MB. */
#define XNU_MAX_KERNEL_SLIDE      0x40000000ULL
#define XNU_KERNEL_SLIDE_STEP     0x200000ULL
/* How far from the start of the kernel collection the kernel's own header is looked for; it is about 1MB in. */
#define XNU_KERNEL_SEARCH_SIZE    0x1000000ULL

/* Upper bound on the size of the kernel's load commands; the real ones take a few KB. */
#define XNU_MAX_SIZEOFCMDS        0x10000

struct mach_header_64 {
    uint32_t magic;        /* mach magic number identifier */
    uint32_t cputype;    /* cpu specifier */
    uint32_t cpusubtype;    /* machine specifier */
    uint32_t filetype;    /* type of file */
    uint32_t ncmds;        /* number of load commands */
    uint32_t sizeofcmds;    /* the size of all the load commands */
    uint32_t flags;        /* flags */
    uint32_t reserved;    /* reserved */
};
typedef struct load_command {
    uint32_t cmd;        /* type of load command */
    uint32_t cmdsize;    /* total size of command in bytes */
} load_command;

struct segment_command_64 { /* for 64-bit architectures */
    uint32_t cmd;        /* LC_SEGMENT_64 */
    uint32_t cmdsize;    /* includes sizeof section_64 structs */
    char segname[16];    /* segment name */
    uint64_t vmaddr;        /* memory address of this segment */
    uint64_t vmsize;        /* memory size of this segment */
    uint64_t fileoff;    /* file offset of this segment */
    uint64_t filesize;    /* amount to map from the file */
//    vm_prot_t	maxprot;	/* maximum VM protection */
//    vm_prot_t	initprot;	/* initial VM protection */
    uint32_t nsects;        /* number of sections in segment */
    uint32_t flags;        /* flags */
};
typedef struct segment_command_64 kernel_segment_command_t;
typedef struct mach_header_64 kernel_mach_header_t;



#endif //LIBVMI_XNU_H
