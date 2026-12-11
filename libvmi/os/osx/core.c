/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
 *
 * Copyright 2011 Sandia Corporation. Under the terms of Contract
 * DE-AC04-94AL85000 with Sandia Corporation, the U.S. Government
 * retains certain rights in this software.
 *
 * Author: Bryan D. Payne (bdpayne@acm.org)
 *
 * This file is part of LibVMI.
 *
 * LibVMI is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * LibVMI is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with LibVMI.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "private.h"
#include "config/config_parser.h"
#include "driver/driver_wrapper.h"
#include "os/osx/osx.h"
#include "os/osx/xnu.h"
#include <string.h>


static status_t init_kernel(vmi_instance_t vmi);

void osx_read_config_ghashtable_entries(char *key, gpointer value,
                                        vmi_instance_t vmi);

static status_t init_from_json_profile(vmi_instance_t vmi)
{

    status_t ret = VMI_FAILURE;
    osx_instance_t osx_instance = vmi->os_data;
    osx_offsets_t *offsets = &osx_instance->offsets;


    if (!offsets->p_pid) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "proc", "p_pid", &offsets->p_pid));
    }
    if (!offsets->p_comm) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "proc", "p_comm", &offsets->p_comm));
    }
    if (!offsets->vmspace) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "task", "map", &offsets->vmspace));
    }
    if (!offsets->pgd) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "pmap", "pm_cr3", &offsets->pgd));
    }
    if (!offsets->pm_ucr3) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "pmap", "pm_ucr3", &offsets->pm_ucr3));
    }
    if (!offsets->pmap) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "_vm_map", "pmap", &offsets->pmap));
    }
    if (!osx_instance->_mh_execute_header) {
        CHECK_SUCCESS(json_profile_lookup(vmi, "_mh_execute_header", NULL, &osx_instance->_mh_execute_header));
    }
    if (!osx_instance->proc_size) {
        CHECK_SUCCESS(vmi->json.handler(vmi->json.root, "proc", NULL, NULL, &osx_instance->proc_size));
    }

    ret = VMI_SUCCESS;
done:
    return ret;
}

status_t osx_init(vmi_instance_t vmi, GHashTable *config)
{

    status_t status = VMI_FAILURE;
    os_interface_t os_interface = NULL;
    bool paused = false;

    CHECK((config != NULL));

    if (vmi->os_data != NULL) {
        errprint("os data already initialized, reinitializing\n");
        free(vmi->os_data);
    }

    vmi->os_data = g_try_malloc0(sizeof(struct osx_instance));
    if (!vmi->os_data) {
        return VMI_FAILURE;
    }

    g_hash_table_foreach(config, (GHFunc) osx_read_config_ghashtable_entries,
                         vmi);

    CHECK_SUCCESS(init_from_json_profile(vmi));

    os_interface = g_malloc(sizeof(struct os_interface));
    CHECK(os_interface);

    bzero(os_interface, sizeof(struct os_interface));
    os_interface->os_get_offset = osx_get_offset;
    os_interface->os_pid_to_pgd = osx_pid_to_pgd;
    os_interface->os_pgd_to_pid = osx_pgd_to_pid;
    os_interface->os_ksym2v = osx_symbol_to_address;
    os_interface->os_usym2rva = NULL;
    os_interface->os_v2sym = NULL;
    os_interface->os_read_unicode_struct = NULL;
    os_interface->os_teardown = osx_teardown;

    vmi->os_interface = os_interface;

    CHECK_SUCCESS(vmi_pause_vm(vmi));
    paused = true;
    CHECK_SUCCESS(init_kernel(vmi));
    CHECK_SUCCESS(osx_symbol_to_address(vmi, "allproc", NULL, &vmi->init_task));

    vmi_resume_vm(vmi);
    return VMI_SUCCESS;

done:
    if (paused) {
        vmi_resume_vm(vmi);
    }
    osx_teardown(vmi);
    return status;
}

status_t osx_get_offset(vmi_instance_t vmi, const char *offset_name, addr_t *offset)
{
    const size_t max_length = 100;
    osx_instance_t osx_instance = vmi->os_data;
    osx_offsets_t *offsets = &osx_instance->offsets;

    CHECK((osx_instance != NULL));
    CHECK((offset_name != NULL || offset != NULL));

    if (strncmp(offset_name, "osx_pmap", max_length) == 0) {
        *offset = offsets->pmap;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "osx_vmspace", max_length) == 0) {
        *offset = offsets->vmspace;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "osx_pid", max_length) == 0) {
        *offset = offsets->p_pid;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "osx_name", max_length) == 0) {
        *offset = offsets->p_comm;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "kslide", max_length) == 0) {
        *offset = osx_instance->k_mmap.slide;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "kernel_load_address", max_length) == 0) {
        *offset = osx_instance->k_mmap.load_address;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "osx_pgd", max_length) == 0) {
        *offset = offsets->pgd;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "kpgd", max_length) == 0) {
        *offset = vmi->kpgd;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "osx_procsize", max_length) == 0) {
        *offset = osx_instance->proc_size;
        return VMI_SUCCESS;
    }

    warnprint("Invalid offset name in osx_get_offset (%s).\n", offset_name);
done:
    return VMI_FAILURE;
}


void osx_read_config_ghashtable_entries(char *key, gpointer value,
                                        vmi_instance_t vmi)
{

    osx_instance_t osx_instance = vmi->os_data;
    osx_offsets_t *offsets = &osx_instance->offsets;

    CHECK((key != NULL || value != NULL));

    if (strncmp(key, "osx_pmap", CONFIG_STR_LENGTH - 1) == 0) {
        offsets->pmap = *(addr_t *) value;
        goto done;
    }

    if (strncmp(key, "osx_vmspace", CONFIG_STR_LENGTH - 1) == 0) {
        offsets->vmspace = *(addr_t *) value;
        goto done;
    }

    if (strncmp(key, "osx_pid", CONFIG_STR_LENGTH - 1) == 0) {
        offsets->p_pid = *(addr_t *) value;
        goto done;
    }

    if (strncmp(key, "osx_name", CONFIG_STR_LENGTH - 1) == 0) {
        offsets->p_comm = *(addr_t *) value;
        goto done;
    }

    if (strncmp(key, "osx_pgd", CONFIG_STR_LENGTH - 1) == 0) {
        offsets->pgd = *(addr_t *) value;
        goto done;
    }

    if (strncmp(key, "kpgd", CONFIG_STR_LENGTH - 1) == 0) {
        vmi->kpgd = *(addr_t *) value;
        goto done;
    }
done:
    return;
}


status_t osx_teardown(vmi_instance_t vmi)
{

    osx_instance_t osx_instance = vmi->os_data;
    if (osx_instance == NULL) {
        goto done;
    }

    free(osx_instance->k_mmap.segments);
    osx_instance->k_mmap.segments = NULL;

    g_free(vmi->os_data);
    vmi->os_data = NULL;
done:
    return VMI_SUCCESS;
}


/*
 * Reads the kernel image through physical memory. This does not depend on the CR3 a vCPU
 * happens to hold: with a vCPU in userspace that is the task's user page table
 * (pmap->pm_ucr3), which does not map the kernel.
 */
static status_t read_kernel_image(vmi_instance_t vmi, addr_t vaddr, size_t count, void *buf)
{
    return vmi_read_pa(vmi, XNU_ID_MAP_VTOP(vaddr), count, buf, NULL);
}

static status_t find_kernel_header(vmi_instance_t vmi, addr_t start, addr_t end, addr_t *load_address)
{
    /*
     In order to find the real loading address of the kernel, we need to do the following:
       - Retrieve _mh_execute_header address from json profile - This is the unslide kernel address.
       - Iterate over the kernel address space and look for mach magic 0xfeedfacf.
       - The kernel is load with MH_PIE flag. so, when we have a match it is the slided load address.

     The kernel collection that holds the kernel since macOS 11 starts with a Mach-O header
     of its own, an MH_FILESET without MH_PIE, which this skips.
     */
    addr_t current;
    kernel_mach_header_t mh = {0};

    for (current = start; current < end; current += PAGE_SIZE) {
        // https://github.com/apple-oss-distributions/xnu/blob/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/osfmk/i386/i386_vm_init.c#L299
        if (VMI_FAILURE == read_kernel_image(vmi, current, sizeof(kernel_mach_header_t), &mh)) {
            continue;
        }
        if (mh.magic != MH_MAGIC_64 || mh.filetype != MH_EXECUTE) {
            continue;
        }
        if (!(mh.flags & MH_PIE)) {
            continue;
        }
        *load_address = current;
        return VMI_SUCCESS;
    }
    return VMI_FAILURE;
}

static status_t read_kernel_segments(vmi_instance_t vmi)
{
    /*
     Parses the load commands of the running kernel and records where each segment was loaded.

     In addition to kernel aslr, segments are relocated individually when the kernel is
     linked into the kernel collection, so each of them has a slide of its own. E.g.
     __DATA_CONST follows __DATA in the kernel binary, but is loaded below __TEXT.
     */
    osx_instance_t osx_instance = vmi->os_data;
    osx_mapping_t *k_mmap = &osx_instance->k_mmap;
    kernel_mach_header_t mh = {0};
    kernel_segment_command_t sgp;
    load_command lc;
    uint8_t *cmds = NULL;
    uint32_t offset = 0;
    osx_segment_t *k_seg;
    status_t status = VMI_FAILURE;

    free(k_mmap->segments);
    k_mmap->segments = NULL;
    k_mmap->count = 0;

    CHECK_SUCCESS(read_kernel_image(vmi, k_mmap->load_address, sizeof(kernel_mach_header_t), &mh));
    CHECK((mh.ncmds != 0 && mh.sizeofcmds <= XNU_MAX_SIZEOFCMDS));
    CHECK((mh.ncmds <= mh.sizeofcmds / sizeof(load_command)));

    cmds = malloc(mh.sizeofcmds);
    CHECK((cmds != NULL));
    CHECK_SUCCESS(read_kernel_image(vmi, k_mmap->load_address + sizeof(kernel_mach_header_t), mh.sizeofcmds, cmds));

    k_mmap->segments = (osx_segment_t *) calloc(mh.ncmds, sizeof(osx_segment_t));
    CHECK((k_mmap->segments != NULL));

    for (uint32_t i = 0; i < mh.ncmds; i++) {
        CHECK((mh.sizeofcmds - offset >= sizeof(load_command)));
        memcpy(&lc, cmds + offset, sizeof(load_command));
        CHECK((lc.cmdsize >= sizeof(load_command) && lc.cmdsize <= mh.sizeofcmds - offset));

        if (lc.cmd == LC_SEGMENT_KERNEL && lc.cmdsize >= sizeof(kernel_segment_command_t)) {
            memcpy(&sgp, cmds + offset, sizeof(kernel_segment_command_t));
            k_seg = &k_mmap->segments[k_mmap->count++];
            k_seg->mstart = sgp.vmaddr;
            k_seg->mend = sgp.vmaddr + sgp.vmsize;
            k_seg->size = sgp.vmsize;
            /* segname is not NUL terminated when it takes all 16 bytes (__LASTDATA_CONST) */
            memcpy(k_seg->name, sgp.segname, sizeof(k_seg->name) - 1);
            k_seg->name[sizeof(k_seg->name) - 1] = '\0';

            /*
             * A stale copy of the header describes segments loaded somewhere else.
             * Several are usually left in memory, so this is not an error.
             */
            if (!strcmp(k_seg->name, "__TEXT") && k_seg->mstart != k_mmap->load_address) {
                goto done;
            }
        }
        offset += lc.cmdsize;
    }
    CHECK((k_mmap->count != 0));

    status = VMI_SUCCESS;
done:
    free(cmds);
    return status;
}

static void layout_kernel_file_segments(vmi_instance_t vmi, addr_t text_alignment)
{
    /*
     The profile holds the addresses of the kernel binary it was made from, and the load
     commands in memory only hold where the segments were loaded. So this rebuilds the layout
     of the binary: the linker places the segments one after the other from
     _mh_execute_header in load command order, except for __HIB, which has a fixed address
     below __TEXT, and for the segment that follows __TEXT, which starts on the boundary
     of the 2MB pages __TEXT is linked with.

     E.g. on macOS 26.6.2 (25G83):

        Name                             File                                   Memory                    Size
        __TEXT          [0xffffff8000200000-0xffffff8000bfc000)	[0xffffff80124e8000-0xffffff8012ee4000)	[0x9fc000]
        __DATA          [0xffffff8000c00000-0xffffff8000eda000)	[0xffffff801334c000-0xffffff8013626000)	[0x2da000]
        __DATA_CONST    [0xffffff8000eda000-0xffffff8000fb1000)	[0xffffff8012410000-0xffffff80124e7000)	[0xd7000]
        __KLDDATA       [0xffffff8000fb1000-0xffffff8000ff1000)	[0xffffff8013626000-0xffffff8013666000)	[0x40000]
        __HIB           [0xffffff8000100000-0xffffff80001b0000)	[0xffffff8012300000-0xffffff80123b0000)	[0xb0000]
        __VECTORS       [0xffffff8000ff1000-0xffffff8000ff2000)	[0xffffff8013666000-0xffffff8013667000)	[0x1000]
        __KLD           [0xffffff8000ff2000-0xffffff8001004000)	[0xffffff8012ee4000-0xffffff8012ef6000)	[0x12000]
        __LASTDATA_CONS [0xffffff8001004000-0xffffff8001005000)	[0xffffff80124e7000-0xffffff80124e8000)	[0x1000]

     The segments after these hold no symbols, and their sizes in memory are those of the
     kernel collection rather than of the kernel binary.
     */
    osx_instance_t osx_instance = vmi->os_data;
    osx_mapping_t *k_mmap = &osx_instance->k_mmap;
    addr_t next = osx_instance->_mh_execute_header;
    osx_segment_t *k_seg;

    dbprint(VMI_DEBUG_OSX, "%5s %32s %40s %23s\n", "Name", "File", "Memory", "Size");
    for (uint32_t i = 0; i < k_mmap->count; i++) {
        k_seg = &k_mmap->segments[i];
        if (!strcmp(k_seg->name, "__HIB")) {
            k_seg->fstart = XNU_HIB_SECTION_BASE;
        } else {
            k_seg->fstart = next;
            next += k_seg->size;
            if (!strcmp(k_seg->name, "__TEXT")) {
                next = (next + text_alignment - 1) & ~(text_alignment - 1);
            }
        }
        k_seg->fend = k_seg->fstart + k_seg->size;
        dbprint(VMI_DEBUG_OSX, "%-15s [0x%2"PRIx64"-0x%2"PRIx64")\t[0x%2"PRIx64"-0x%2"PRIx64")\t[0x%lx]\n", k_seg->name,
                k_seg->fstart, k_seg->fend, k_seg->mstart, k_seg->mend, k_seg->size);
    }
}

static status_t init_kpgd(vmi_instance_t vmi)
{
    /*
     IdlePML4 points to the kernel's PML4, through the identity mapping; it is what
     kernel_pmap->pm_cr3 is set from. Taking the page table root from it rather than from
     a vCPU's CR3 does not depend on what the vCPU was running.

     IdlePML4 lives in __DATA, so this also checks that the segments were laid out
     properly: a wrong layout gives a pointer that does not map the kernel where we found it.
     */
    osx_instance_t osx_instance = vmi->os_data;
    osx_mapping_t *k_mmap = &osx_instance->k_mmap;
    addr_t idle_pml4_address = 0;
    addr_t idle_pml4 = 0;
    addr_t paddr = 0;
    status_t status = VMI_FAILURE;

    CHECK_SUCCESS(osx_symbol_to_address(vmi, "IdlePML4", NULL, &idle_pml4_address));
    CHECK_SUCCESS(read_kernel_image(vmi, idle_pml4_address, sizeof(idle_pml4), &idle_pml4));
    CHECK(((idle_pml4 & ~0xFFFFFFFFULL) == XNU_VM_MIN_KERNEL_ADDRESS && (idle_pml4 & (PAGE_SIZE - 1)) == 0));
    CHECK_SUCCESS(vmi_pagetable_lookup(vmi, XNU_ID_MAP_VTOP(idle_pml4), k_mmap->load_address, &paddr));
    CHECK((paddr == XNU_ID_MAP_VTOP(k_mmap->load_address)));

    vmi->kpgd = XNU_ID_MAP_VTOP(idle_pml4);
    dbprint(VMI_DEBUG_MISC, "**set vmi->kpgd (0x%.16"PRIx64").\n", vmi->kpgd);

    status = VMI_SUCCESS;
done:
    return status;
}

static status_t init_kernel_in_range(vmi_instance_t vmi, addr_t start, addr_t end)
{
    /*
     Older kernels have a __TEXT that ends on a 2MB boundary anyway, so both alignments
     give the same layout for them; trying the plain page size as well keeps a kernel
     linked without 2MB pages working.
     */
    static const addr_t text_alignments[] = { XNU_TEXT_SEG_PAGE_SIZE, PAGE_SIZE };
    osx_instance_t osx_instance = vmi->os_data;
    osx_mapping_t *k_mmap = &osx_instance->k_mmap;

    while (VMI_SUCCESS == find_kernel_header(vmi, start, end, &k_mmap->load_address)) {
        k_mmap->slide = k_mmap->load_address - osx_instance->_mh_execute_header;
        start = k_mmap->load_address + PAGE_SIZE;

        if (VMI_FAILURE == read_kernel_segments(vmi)) {
            continue;
        }
        for (size_t i = 0; i < sizeof(text_alignments) / sizeof(text_alignments[0]); i++) {
            layout_kernel_file_segments(vmi, text_alignments[i]);
            if (VMI_SUCCESS == init_kpgd(vmi)) {
                dbprint(VMI_DEBUG_OSX, "** Calculated Kernel load address 0x%"PRIx64" |  Kernel slide 0x%x\n",
                        k_mmap->load_address,
                        k_mmap->slide);
                return VMI_SUCCESS;
            }
        }
    }
    return VMI_FAILURE;
}

static status_t init_kernel(vmi_instance_t vmi)
{
    /*
     The kernel slide is a multiple of 2MB, and what is loaded at _mh_execute_header plus the
     slide starts with a Mach-O header: the kernel itself, or the kernel collection that holds
     it a little further. So only look at these addresses first: reading every page of the
     range maps up to 256K guest pages, which takes seconds.
     */
    osx_instance_t osx_instance = vmi->os_data;
    addr_t start = osx_instance->_mh_execute_header;
    addr_t end = start + XNU_MAX_KERNEL_SLIDE;
    uint32_t magic = 0;

    for (addr_t base = start; base < end; base += XNU_KERNEL_SLIDE_STEP) {
        if (VMI_FAILURE == read_kernel_image(vmi, base, sizeof(magic), &magic) || magic != MH_MAGIC_64) {
            continue;
        }
        if (VMI_SUCCESS == init_kernel_in_range(vmi, base, base + XNU_KERNEL_SEARCH_SIZE)) {
            return VMI_SUCCESS;
        }
    }

    return init_kernel_in_range(vmi, start, end);
}
