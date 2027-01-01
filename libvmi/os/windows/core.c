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

#include <assert.h>

#include "private.h"
#include "libvmi/peparse.h"
#include "os/windows/windows.h"
#include "driver/driver_wrapper.h"
#include "config/config_parser.h"

// See http://en.wikipedia.org/wiki/Windows_NT
static inline
win_ver_t ntbuild2version(uint16_t ntbuildnumber)
{
    switch (ntbuildnumber) {
        case 2195:
            return VMI_OS_WINDOWS_2000;
        case 2600:
        case 3790:
            return VMI_OS_WINDOWS_XP;
        case 6000:
        case 6001:
        case 6002:
            return VMI_OS_WINDOWS_VISTA;
        case 7600:
        case 7601:
            return VMI_OS_WINDOWS_7;
        case 9200:
        case 9600:
            return VMI_OS_WINDOWS_8;
        case 10240:
        case 10586:
        case 14393:
        case 18432:
        case 19041:
            return VMI_OS_WINDOWS_10;
        default:
            break;
    }
    return VMI_OS_WINDOWS_UNKNOWN;
};

win_ver_t pe2version(vmi_instance_t vmi, addr_t kernbase_pa, uint16_t* major, uint16_t* minor)
{
    // Clear in/out
    *major = 0;
    *minor = 0;

    // Examine the PE header to determine the version
    uint16_t optional_header_type = 0;
    struct optional_header_pe32 *oh32 = NULL;
    struct optional_header_pe32plus *oh32plus = NULL;
    uint8_t pe[VMI_PS_4KB] = {0};

    ACCESS_CONTEXT(ctx, .addr = kernbase_pa);

    if ( VMI_FAILURE == peparse_get_image(vmi, &ctx, VMI_PS_4KB, pe) ) {
        return VMI_OS_WINDOWS_NONE;
    }

    peparse_assign_headers(pe, NULL, NULL, &optional_header_type, NULL, &oh32, &oh32plus);

    switch (optional_header_type) {
        case IMAGE_PE32_MAGIC:
            *major=oh32->major_os_version;
            *minor=oh32->minor_os_version;
            break;
        case IMAGE_PE32_PLUS_MAGIC:
            *major=oh32plus->major_os_version;
            *minor=oh32plus->minor_os_version;
            break;
        default:
            return VMI_OS_WINDOWS_NONE;
    };

    switch (*major) {
        case 3:
        case 4:
            // This is Windows NT but it is not supported
            return VMI_OS_WINDOWS_NONE;
        case 5:
            switch (*minor) {
                case 0:
                    return VMI_OS_WINDOWS_2000;
                case 1:
                    return VMI_OS_WINDOWS_XP;
                case 2:
                    return VMI_OS_WINDOWS_2003;
            };
            break;
        case 6:
            switch (*minor) {
                case 0:
                    return VMI_OS_WINDOWS_VISTA;
                case 1:
                    return VMI_OS_WINDOWS_7;
                case 2:
                case 3:
                    return VMI_OS_WINDOWS_8;
            };
            break;
        case 10:
            switch (*minor) {
                case 0:
                    return VMI_OS_WINDOWS_10;
            };
            break;
    };

    return VMI_OS_WINDOWS_NONE;
}

static inline
status_t check_pdbase_offset(vmi_instance_t vmi)
{
    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;

    if (!windows->pdbase_offset) {
        if (VMI_FAILURE == json_profile_lookup(vmi, "_KPROCESS", "DirectoryTableBase", &windows->pdbase_offset)) {
            dbprint(VMI_DEBUG_MISC, "--win_pdbase is undefined\n");
            goto done;
        }
    }

    ret = VMI_SUCCESS;

done:
    return ret;
}

addr_t
get_ntoskrnl_base(
    vmi_instance_t vmi,
    addr_t page_paddr)
{
    addr_t ret = 0;
    ACCESS_CONTEXT(ctx, .addr = page_paddr);

    for (; ctx.addr + VMI_PS_4KB < vmi->max_physical_address; ctx.addr += VMI_PS_4KB) {

        uint8_t page[VMI_PS_4KB];
        if (VMI_FAILURE == peparse_get_image(vmi, &ctx, VMI_PS_4KB, page))
            continue;

        struct pe_header *pe_header = NULL;
        struct dos_header *dos_header = NULL;
        void *optional_pe_header = NULL;
        uint16_t optional_header_type = 0;
        struct export_table et;

        peparse_assign_headers(page, &dos_header, &pe_header, &optional_header_type, &optional_pe_header, NULL, NULL);
        addr_t export_header_offset =
            peparse_get_idd_rva(IMAGE_DIRECTORY_ENTRY_EXPORT, &optional_header_type, optional_pe_header, NULL, NULL);

        if (!export_header_offset || ctx.addr + export_header_offset >= vmi->max_physical_address)
            continue;

        if ( VMI_SUCCESS == vmi_read_pa(vmi, ctx.addr + export_header_offset, sizeof(struct export_table), &et, NULL) ) {
            if ( !(et.export_flags || !et.name) && ctx.addr + et.name + 12 >= vmi->max_physical_address)
                continue;

            unsigned char name[13] = {0};
            if ( VMI_FAILURE == vmi_read_pa(vmi, ctx.addr + et.name, 12, name, NULL) )
                continue;

            if (!strcmp("ntoskrnl.exe", (char*)name)) {
                ret = ctx.addr;
                break;
            }
        } else {
            continue;
        }
    }

    return ret;
}

/* Tries to determine the page mode based on the kpgd found via heuristics */
static status_t
find_page_mode(
    vmi_instance_t vmi)
{

    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;
    uint32_t mask = ~0;

    if (!windows) {
        errprint("Windows functions not initialized in %s\n", __FUNCTION__);
        return VMI_FAILURE;
    }

    if (!windows->ntoskrnl || !windows->ntoskrnl_va) {
        errprint("Windows kernel virtual and physical address required for determining page mode\n");
        return VMI_FAILURE;
    }

    if (!vmi->kpgd) {
        errprint("Windows kernel directory table base not set, can't determine page mode\n");
        return VMI_FAILURE;
    }

    dbprint(VMI_DEBUG_MISC, "--trying VMI_PM_LEGACY\n");
    vmi->page_mode = VMI_PM_LEGACY;

    /* As the size of vmi->kpgd is 64-bit, we mask it to be 32-bit here */
    if (VMI_SUCCESS == arch_init(vmi)) {
        addr_t test = 0;
        if ( VMI_SUCCESS == vmi_pagetable_lookup(vmi, (vmi->kpgd & mask), windows->ntoskrnl_va, &test) &&
                test == windows->ntoskrnl) {
            vmi->kpgd &= mask;
            goto found_pm;
        }
    }

    dbprint(VMI_DEBUG_MISC, "--trying VMI_PM_PAE\n");
    vmi->page_mode = VMI_PM_PAE;

    /* As the size of vmi->kpgd is 64-bit, we mask it to be only 32-bit here */
    if (VMI_SUCCESS == arch_init(vmi)) {
        addr_t test = 0;
        if ( VMI_SUCCESS == vmi_pagetable_lookup(vmi, (vmi->kpgd & mask), windows->ntoskrnl_va, &test) &&
                test == windows->ntoskrnl) {
            vmi->kpgd &= mask;
            goto found_pm;
        }
    }

    dbprint(VMI_DEBUG_MISC, "--trying VMI_PM_IA32E\n");
    vmi->page_mode = VMI_PM_IA32E;

    if (VMI_SUCCESS == arch_init(vmi)) {
        addr_t test = 0;
        if ( VMI_SUCCESS == vmi_pagetable_lookup(vmi, vmi->kpgd, windows->ntoskrnl_va, &test) &&
                test == windows->ntoskrnl) {
            goto found_pm;
        }
    }

    goto done;

found_pm:
    ret = VMI_SUCCESS;

done:
    return ret;
}

/* Tries to find the kernel page directory by doing an exhaustive search
 * through the memory space for the System process.  The page directory
 * location is then pulled from this eprocess struct.
 */
static status_t
get_kpgd_method2(
    vmi_instance_t vmi)
{
    addr_t sysproc = 0;
    windows_instance_t windows = NULL;

    if (vmi->os_data == NULL) {
        errprint("VMI_ERROR: No OS data initialized\n");
        return VMI_FAILURE;
    }

    windows = vmi->os_data;
    sysproc = windows->sysproc;

    /* get address for System process */
    if (!sysproc) {
        if ((sysproc = windows_find_eprocess(vmi, "System")) == 0) {
            dbprint(VMI_DEBUG_MISC, "--failed to find System process.\n");
            goto error_exit;
        }
        printf("LibVMI Suggestion: set win_sysproc=0x%"PRIx64" in libvmi.conf for faster startup.\n",
               sysproc);
    }
    dbprint(VMI_DEBUG_MISC, "--got PA to PsInitialSystemProcess (0x%.16"PRIx64").\n",
            sysproc);

    /* Get address for page directory (from system process).
       We are reading 64-bit value here deliberately as we might not know the page mode yet */
    if (VMI_FAILURE ==
            vmi_read_64_pa(vmi,
                           sysproc +
                           windows->pdbase_offset,
                           &vmi->kpgd)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve PD for System process\n");
        goto error_exit;
    }

    if (!vmi->kpgd) {
        dbprint(VMI_DEBUG_MISC, "--kpgd was zero\n");
        goto error_exit;
    }

    if (VMI_FAILURE ==
            vmi_read_64_pa(vmi,
                           sysproc + windows->tasks_offset,
                           &vmi->init_task)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve address of System process\n");
        goto error_exit;
    }

    vmi->init_task -= windows->tasks_offset;

    /* If the page mode is already known to be 32-bit we just mask the value here.
       If don't know the page mode yet it will be determined using heuristics in find_page_mode later. */
    switch (vmi->page_mode) {
        case VMI_PM_LEGACY:
        case VMI_PM_PAE: {
            uint32_t mask = ~0;
            vmi->kpgd &= mask;
            vmi->init_task &= mask;
            break;
        }
        default:
            break;
    }

    dbprint(VMI_DEBUG_MISC, "**set kpgd (0x%.16"PRIx64").\n", vmi->kpgd);
    dbprint(VMI_DEBUG_MISC, "**set init_task (0x%.16"PRIx64").\n", vmi->init_task);

    return VMI_SUCCESS;

error_exit:
    return VMI_FAILURE;
}

addr_t
windows_find_cr3(
    vmi_instance_t vmi)
{
    get_kpgd_method2(vmi);
    return vmi->kpgd;
}

/* Tries to find the kernel page directory using the RVA value for
 * PSInitialSystemProcess and the ntoskrnl value to lookup the System
 * process, and the extract the page directory location from this
 * eprocess struct.
 */
static status_t
get_kpgd_method1(
    vmi_instance_t vmi)
{
    addr_t sysproc = 0;
    windows_instance_t windows = NULL;

    if (vmi->os_data == NULL) {
        errprint("VMI_ERROR: No OS data initialized\n");
        return VMI_FAILURE;
    }

    windows = vmi->os_data;

    if (VMI_FAILURE ==
            vmi_read_addr_ksym(vmi, "PsInitialSystemProcess", &sysproc)) {
        dbprint(VMI_DEBUG_MISC, "--failed to read pointer for system process\n");
        goto error_exit;
    }

    if (VMI_FAILURE == vmi_translate_kv2p(vmi, sysproc, &sysproc) )
        goto error_exit;

    dbprint(VMI_DEBUG_MISC, "--got PA to PsInitialSystemProcess (0x%.16"PRIx64").\n",
            sysproc);

    if (VMI_FAILURE ==
            vmi_read_addr_pa(vmi,
                             sysproc +
                             windows->pdbase_offset,
                             &vmi->kpgd)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve pointer for system process\n");
        goto error_exit;
    }

    if (!vmi->kpgd) {
        dbprint(VMI_DEBUG_MISC, "--kpgd was zero\n");
        goto error_exit;
    }
    dbprint(VMI_DEBUG_MISC, "**set kpgd (0x%.16"PRIx64").\n", vmi->kpgd);

    if (VMI_FAILURE ==
            vmi_read_addr_pa(vmi,
                             sysproc + windows->tasks_offset,
                             &vmi->init_task)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve address of System process\n");
        goto error_exit;
    }
    vmi->init_task -= windows->tasks_offset;
    dbprint(VMI_DEBUG_MISC, "**set init_task (0x%.16"PRIx64").\n", vmi->init_task);

    return VMI_SUCCESS;

error_exit:
    return VMI_FAILURE;
}

static status_t
get_kpgd_method0(
    vmi_instance_t vmi)
{
    addr_t sysproc_va = 0;
    addr_t sysproc_pa = 0;
    addr_t active_process_head = 0;
    windows_instance_t windows = NULL;
    vmi_pid_t pid = 4;
    size_t len = sizeof(vmi_pid_t);
    addr_t kpgd = 0;

    if (vmi->os_data == NULL) {
        errprint("VMI_ERROR: No OS data initialized\n");
        return VMI_FAILURE;
    }

    windows = vmi->os_data;

    if (VMI_FAILURE == vmi_read_addr_ksym(vmi, "PsActiveProcessHead", &active_process_head)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve PsActiveProcessHead\n");
        goto error_exit;
    }

    dbprint(VMI_DEBUG_MISC, "--starting search from PsActiveProcessHead (0x%.16"PRIx64") using kpgd (0x%.16"PRIx64").\n",
            active_process_head, vmi->kpgd);

    sysproc_va = eprocess_list_search(vmi, active_process_head - windows->tasks_offset, windows->pid_offset, len, &pid);

    if (sysproc_va == 0) {
        dbprint(VMI_DEBUG_MISC, "--failed to find system process with pid 4\n");
        goto error_exit;
    }

    sysproc_va -= windows->tasks_offset;
    dbprint(VMI_DEBUG_MISC, "--Found System process at %lx\n", sysproc_va);
    if ( VMI_FAILURE == vmi_translate_kv2p(vmi, sysproc_va, &sysproc_pa) ) {
        dbprint(VMI_DEBUG_MISC, "--failed to translate System process\n");
        goto error_exit;
    }

    dbprint(VMI_DEBUG_MISC, "--Found System process physical address at %lx\n", sysproc_pa);

    if (VMI_FAILURE ==
            vmi_read_addr_pa(vmi,
                             sysproc_pa +
                             windows->pdbase_offset,
                             &kpgd)) {
        dbprint(VMI_DEBUG_MISC, "--failed to resolve pointer for system process\n");
        goto error_exit;
    }

    if (!kpgd) {
        dbprint(VMI_DEBUG_MISC, "--kpgd was zero\n");
        goto error_exit;
    }
    vmi->kpgd = kpgd;
    dbprint(VMI_DEBUG_MISC, "**set kpgd (0x%.16"PRIx64").\n", vmi->kpgd);

    vmi->init_task = sysproc_va;
    dbprint(VMI_DEBUG_MISC, "**set init_task (0x%.16"PRIx64").\n", vmi->init_task);

    return VMI_SUCCESS;

error_exit:
    return VMI_FAILURE;
}

status_t windows_get_kernel_struct_offset(vmi_instance_t vmi, const char* symbol, const char* member, addr_t *addr)
{
    return json_profile_lookup(vmi, symbol, member, addr);
}

status_t windows_get_offset(vmi_instance_t vmi, const char* offset_name, addr_t *offset)
{
    const size_t max_length = 100;
    windows_instance_t windows = vmi->os_data;

    if (windows == NULL) {
        errprint("VMI_ERROR: OS instance not initialized\n");
        return VMI_FAILURE;
    }

    if (strncmp(offset_name, "win_ntoskrnl", max_length) == 0) {
        *offset = windows->ntoskrnl;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_ntoskrnl_va", max_length) == 0) {
        *offset = windows->ntoskrnl_va;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_tasks", max_length) == 0) {
        *offset = windows->tasks_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_pdbase", max_length) == 0) {
        *offset = windows->pdbase_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_pid", max_length) == 0) {
        *offset = windows->pid_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_pname", max_length) == 0) {
        if (windows->pname_offset == 0) {
            windows->pname_offset = find_pname_offset(vmi, NULL);
            if (windows->pname_offset == 0) {
                dbprint(VMI_DEBUG_MISC, "--failed to find pname_offset\n");
                return VMI_FAILURE;
            }
        }

        *offset = windows->pname_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_kdvb", max_length) == 0) {
        *offset = windows->kdbg_va;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_sysproc", max_length) == 0) {
        *offset = windows->sysproc;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_kpcr", max_length) == 0) {
        *offset = windows->kpcr_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "win_kdbg", max_length) == 0) {
        *offset = windows->kdbg_offset;
        return VMI_SUCCESS;
    } else if (strncmp(offset_name, "kpgd", max_length) == 0) {
        *offset = vmi->kpgd;
        return VMI_SUCCESS;
    }

    warnprint("Invalid offset name in windows_get_offset (%s).\n",
              offset_name);
    return VMI_FAILURE;
}

void windows_read_config_ghashtable_entries(char* key, gpointer value,
        vmi_instance_t vmi)
{

    windows_instance_t windows_instance = vmi->os_data;

    if (strncmp(key, "win_ntoskrnl", CONFIG_STR_LENGTH) == 0) {
        windows_instance->ntoskrnl = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "win_ntoskrnl_va", CONFIG_STR_LENGTH) == 0) {
        windows_instance->ntoskrnl_va = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "win_tasks", CONFIG_STR_LENGTH) == 0) {
        windows_instance->tasks_offset = *(unsigned int *)value;
        goto _done;
    }

    if (strncmp(key, "win_pdbase", CONFIG_STR_LENGTH) == 0) {
        windows_instance->pdbase_offset = *(unsigned int *)value;
        goto _done;
    }

    if (strncmp(key, "win_pid", CONFIG_STR_LENGTH) == 0) {
        windows_instance->pid_offset = *(unsigned int *)value;
        goto _done;
    }

    if (strncmp(key, "win_pname", CONFIG_STR_LENGTH) == 0) {
        windows_instance->pname_offset = *(unsigned int *)value;
        goto _done;
    }

    if (strncmp(key, "win_kdvb", CONFIG_STR_LENGTH) == 0) {
        windows_instance->kdbg_va = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "win_sysproc", CONFIG_STR_LENGTH) == 0) {
        windows_instance->sysproc = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "win_kpcr", CONFIG_STR_LENGTH) == 0) {
        windows_instance->kpcr_offset = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "win_kdbg", CONFIG_STR_LENGTH) == 0) {
        windows_instance->kdbg_offset = *(addr_t *)value;
        goto _done;
    }

    if (strncmp(key, "kpgd", CONFIG_STR_LENGTH) == 0) {
        vmi->kpgd = *(addr_t *)value;
        goto _done;
    }

_done:
    return;
}

static status_t
get_kpgd_from_json_profile(vmi_instance_t vmi)
{
    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;
    addr_t sysproc_pointer_rva = 0;
    addr_t sysproc_pdbase_addr = 0;

    /* The kernel base and the pdbase offset should have already been found
     * and vmi->kpgd should be holding a CR3 value */
    if ( !json_profile(vmi) || !windows->ntoskrnl || !windows->pdbase_offset || !vmi->kpgd )
        return ret;

    if ( vmi->kpgd && windows->sysproc )
        return VMI_SUCCESS;

    dbprint(VMI_DEBUG_MISC, "**Getting kernel page directory from JSON profile\n");

    if ( !windows->sysproc ) {
        ret = json_profile_lookup(vmi, "PsInitialSystemProcess", NULL, &sysproc_pointer_rva);
        if ( VMI_FAILURE == ret )
            return ret;

        // try to find _physical_ address of Initial system process pointer
        if ( VMI_FAILURE == vmi_pagetable_lookup(vmi, vmi->kpgd, windows->ntoskrnl_va + sysproc_pointer_rva, &sysproc_pdbase_addr) )
            return ret;

        // read _virtual_ address of Initial system process
        ret = vmi_read_addr_pa(vmi, sysproc_pdbase_addr, &windows->sysproc);
        if ( VMI_FAILURE == ret )
            return ret;

        dbprint(VMI_DEBUG_MISC, "**Found PsInitialSystemProcess at 0x%lx\n", windows->sysproc);
    }

    if ( VMI_FAILURE == vmi_pagetable_lookup(vmi, vmi->kpgd, windows->sysproc + windows->pdbase_offset, &sysproc_pdbase_addr) )
        return VMI_FAILURE;

    ret = vmi_read_addr_pa(vmi, sysproc_pdbase_addr, &vmi->kpgd);
    if ( ret == VMI_SUCCESS && vmi->kpgd )
        return VMI_SUCCESS;

    return VMI_FAILURE;
}

static status_t
find_windows_version_from_json_profile(vmi_instance_t vmi)
{
    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;
    uint16_t ntbuildnumber = 0;

    // Let's do some sanity checking
    if (!windows->ntoskrnl)
        goto done;

    // Let's check the PE header 
    windows->version = pe2version(vmi, windows->ntoskrnl, &windows->major, &windows->minor);

    if (VMI_OS_WINDOWS_NONE == windows->version) {

        if (VMI_FAILURE == vmi_read_16_ksym(vmi, "NtBuildNumber", &ntbuildnumber)) {
            goto done;
        }
        // Let's see if we know the buildnumber if PE parsing failed 
        windows->build = ntbuildnumber;
        windows->version = ntbuild2version(ntbuildnumber);

        if (VMI_OS_WINDOWS_NONE == windows->version) {
            dbprint(VMI_DEBUG_MISC, "Failed to find a known version of Windows, "
                    "the JSON Profile may be incorrect for this VM or the version of Windows is not supported!\n");
            goto done;
        }
    }

    ret = VMI_SUCCESS;

done:
    return ret;
}

static status_t kpcr_get_x86(vmi_instance_t vmi, reg_t *kpcr_reg)
{
    registers_t regs;
    if (VMI_FAILURE ==  driver_get_vcpuregs(vmi, &regs, 0)) {
        dbprint(VMI_DEBUG_MISC, "** driver_get_vcpuregs(..) failed.\n");
        return VMI_FAILURE;
    }

    // check current privelege level for 32-bit Windows
    if (regs.x86.cs_sel & 0x3) {
        // we are not in kernel mode, so read KPCR from GDT
        reg_t segment;
        if (VMI_FAILURE == vmi_read_64_va(vmi, regs.x86.gdtr_base + 0x0030, 0, &segment)) {
            dbprint(VMI_DEBUG_MISC, "** vmi_read_64_va(..) failed.\n");
            return VMI_FAILURE;
        }
        *kpcr_reg = (segment & 0xff00000000000000) >> 32 | (segment & 0x000000ffffff0000) >> 16;
    } else {
        // we are in kernel mode, so read KPCR from passed register
        *kpcr_reg = regs.x86.fs_base;
    }

    return VMI_SUCCESS;
}

static status_t kpcr_get(vmi_instance_t vmi, reg_t kpcr_register_to_use, reg_t *kpcr_reg)
{
    if ((vmi->page_mode == VMI_PM_LEGACY || vmi->page_mode == VMI_PM_PAE) && kpcr_register_to_use == FS_BASE) {
        dbprint(VMI_DEBUG_MISC, "** Trying kpcr_get_x86 to get KPCR.\n");
        if (VMI_FAILURE == kpcr_get_x86(vmi, kpcr_reg)) {
            dbprint(VMI_DEBUG_MISC, "** kpcr_get_x86(..) failed.\n");
            return VMI_FAILURE;
        }
    } else {
        dbprint(VMI_DEBUG_MISC, "** Trying kpcr_register_to_use to get KPCR.\n");
        if (VMI_FAILURE == driver_get_vcpureg(vmi, kpcr_reg, kpcr_register_to_use, 0)) {
            dbprint(VMI_DEBUG_MISC, "** driver_get_vcpureg(..) failed.\n");
            return VMI_FAILURE;
        }
    }

    return VMI_SUCCESS;
}

static status_t kpcr_find1(vmi_instance_t vmi, windows_instance_t windows, reg_t kpcr_reg)
{
    dbprint(VMI_DEBUG_MISC, "** Trying kpcr_find1\n");

    addr_t kpcr_rva;
    if (VMI_FAILURE == json_profile_lookup(vmi, "KiInitialPCR", NULL, &kpcr_rva))
        return VMI_FAILURE;

    if ( kpcr_reg < kpcr_rva ) { // Zero offset seems ok. Maybe negative will work too? ;)
        dbprint(VMI_DEBUG_MISC, "**vCPU0 doesn't seem to have KiInitialPCR mapped,"
                " (kpcr < kpcr_rva) (KiInitialPCR) can't init from JSON profile. Kpcr=0x%" PRIx64 "kpcr_rva=0x%" PRIx64 "\n",
                kpcr_reg, kpcr_rva);
        return VMI_FAILURE;
    }

    if (vmi->page_mode == VMI_PM_IA32E && kpcr_reg < 0xffff800000000000) { // We are in 64bit user mode, this is not KPCR
        dbprint(VMI_DEBUG_MISC, "**Error while init from JSON profile. Getting KPCR from user mode or just after syscall before 'swapgs'.\n");
        dbprint(VMI_DEBUG_MISC, "**vCPU0 doesn't seem to have KiInitialPCR mapped,"
                " can't init from JSON profile. Kpcr=0x%" PRIx64 ", kpcr_rva=0x%" PRIx64 "\n",
                kpcr_reg, kpcr_rva);
        return VMI_FAILURE;
    }

    // If the JSON profile has KiInitialPCR we have Win 7+
    windows->ntoskrnl_va = kpcr_reg - kpcr_rva;

    return VMI_SUCCESS;
}

static status_t kpcr_find2(vmi_instance_t vmi, windows_instance_t windows)
{
    dbprint(VMI_DEBUG_MISC, "** Trying kpcr_find2\n");

    addr_t kisystemcall64shadow, kisystemcall32shadow;
    reg_t lstar, cstar;

    if ( VMI_FAILURE == json_profile_lookup(vmi, "KiSystemCall64Shadow", NULL, &kisystemcall64shadow) )
        return VMI_FAILURE;

    if (VMI_FAILURE == vmi_get_vcpureg(vmi, &lstar, MSR_LSTAR, 0)) {
        dbprint(VMI_DEBUG_MISC, "Error reading MSR_LSTAR\n");
        return VMI_FAILURE;
    }

    if (VMI_FAILURE == vmi_get_vcpureg(vmi, &cstar, MSR_CSTAR, 0)) {
        dbprint(VMI_DEBUG_MISC, "Error reading MSR_CSTAR\n");
        return VMI_FAILURE;
    }

    if (VMI_FAILURE == json_profile_lookup(vmi, "KiSystemCall32Shadow", NULL, &kisystemcall32shadow)) {
        dbprint(VMI_DEBUG_MISC, "Error retrieving rva of KiSystemCall32Shadow\n");
        return VMI_FAILURE;
    }

    addr_t ntbaseaddress = lstar - kisystemcall64shadow;
    addr_t ntbaseaddress_chk = cstar - kisystemcall32shadow;

    if (ntbaseaddress != ntbaseaddress_chk) {
        dbprint(VMI_DEBUG_MISC, "Error calculating NT base address\n");
        return VMI_FAILURE;
    }

    windows->ntoskrnl_va = ntbaseaddress;

    if ( VMI_FAILURE == vmi_translate_kv2p(vmi, windows->ntoskrnl_va, &windows->ntoskrnl) )
        return VMI_FAILURE;

    return VMI_SUCCESS;
}

static status_t kpcr_find3(vmi_instance_t vmi, windows_instance_t windows)
{
    dbprint(VMI_DEBUG_MISC, "** Trying kpcr_find3\n");

    /* With KVA shadowing (the Meltdown mitigation) the IDT in use while a vCPU runs user
     * code points to the trampolines of the shadow section, not to the handlers, so the
     * RVA of both are tried and the one giving a kernel base with a PE header wins. */
    static const char *int0_symbols[] = {
        "KiDivideErrorFault", "KiTrap00", "KiDivideErrorFaultShadow", "KiTrap00Shadow"
    };
    reg_t idt = 0;
    uint32_t int0_high = 0;
    uint16_t int0_low = 0, int0_middle = 0;

    // Some Windows10+ JSON profiles don't have KiInitialPCR defined so we use the IDT route
    // For the layout of the IDT entry see http://wiki.osdev.org/Interrupt_Descriptor_Table
    if ( VMI_FAILURE == driver_get_vcpureg(vmi, &idt, IDTR_BASE, 0) )
        return VMI_FAILURE;
    if ( VMI_FAILURE == vmi_read_16_va(vmi, idt, 0, &int0_low) )
        return VMI_FAILURE;
    if ( VMI_FAILURE == vmi_read_16_va(vmi, idt + 6, 0, &int0_middle))
        return VMI_FAILURE;
    if (VMI_PM_IA32E == vmi->page_mode && VMI_FAILURE == vmi_read_32_va(vmi, idt + 8, 0, &int0_high))
        return VMI_FAILURE;

    addr_t int0 = ((uint64_t)int0_high << 32) | ((uint64_t)int0_middle << 16) | int0_low;

    for (size_t i = 0; i < sizeof(int0_symbols) / sizeof(int0_symbols[0]); i++) {
        addr_t int0_rva = 0, base = 0;
        uint16_t mz = 0;

        if ( VMI_FAILURE == json_profile_lookup(vmi, int0_symbols[i], NULL, &int0_rva) || int0_rva > int0 )
            continue;

        base = int0 - int0_rva;
        if ( (base & VMI_BIT_MASK(0, 11)) || !windows_is_kernel_address(vmi, base) )
            continue;
        if ( VMI_FAILURE == vmi_read_16_va(vmi, base, 0, &mz) || mz != 0x5a4d ) /* "MZ" */
            continue;

        windows->ntoskrnl_va = base;
        return VMI_SUCCESS;
    }

    return VMI_FAILURE;
}

static status_t kpcr_find4(vmi_instance_t vmi, windows_instance_t windows, reg_t kpcr_reg)
{
    dbprint(VMI_DEBUG_MISC, "** Trying kpcr_find4\n");

    // If we are in live mode and still don't have the kernel base the KPCR has to be
    // at this VA (XP/Vista) and the KPCR trick [1] is still valid.
    // [1] http://moyix.blogspot.de/2008/04/finding-kernel-global-variables-in.html
    if (kpcr_reg != 0x00000000ffdff000)
        return VMI_FAILURE;

    addr_t kdvb = 0, kdvb_offset = 0, kernbase_offset = 0;

    if ( VMI_FAILURE == json_profile_lookup(vmi, "_KPCR", "KdVersionBlock", &kdvb_offset) )
        return VMI_FAILURE;
    if ( VMI_FAILURE == json_profile_lookup(vmi, "_DBGKD_GET_VERSION64", "KernBase", &kernbase_offset) )
        return VMI_FAILURE;
    if ( VMI_FAILURE == vmi_read_addr_va(vmi, kpcr_reg+kdvb_offset, 0, &kdvb) )
        return VMI_FAILURE;
    if ( VMI_FAILURE == vmi_read_addr_va(vmi, kdvb+kernbase_offset, 0, &windows->ntoskrnl_va) )
        return VMI_FAILURE;

    return VMI_SUCCESS;
}

static status_t
init_from_json_profile_real(vmi_instance_t vmi, reg_t kpcr_register_to_use)
{
    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;
    dbprint(VMI_DEBUG_MISC, "**Trying to init from JSON profile\n");

    if (kpcr_register_to_use) {
        reg_t kpcr_reg = 0;

        if (VMI_FAILURE == kpcr_get(vmi, kpcr_register_to_use, &kpcr_reg)) {
            dbprint(VMI_DEBUG_MISC, "** kpcr_get(..) failed.\n");
            goto done;
        }

        if ( VMI_SUCCESS == kpcr_find1(vmi, windows, kpcr_reg) ) {}
        else if ( VMI_SUCCESS == kpcr_find2(vmi, windows) ) {}
        else if ( VMI_SUCCESS == kpcr_find3(vmi, windows) ) {}
        else if ( VMI_SUCCESS == kpcr_find4(vmi, windows, kpcr_reg) ) {}
        else goto done;

        if ( VMI_FAILURE == vmi_translate_kv2p(vmi, windows->ntoskrnl_va, &windows->ntoskrnl) || !windows->ntoskrnl ) {
            /*
             * If the CR3 value points to a pagetable that hasn't been setup yet
             * we need to resort to finding a valid pagetable the old fashioned way.
             */
            windows_find_cr3(vmi);
            if ( VMI_FAILURE == vmi_translate_kv2p(vmi, windows->ntoskrnl_va, &windows->ntoskrnl) )
                goto done;
        }

        dbprint(VMI_DEBUG_MISC, "**KernBase PA=0x%"PRIx64"\n", windows->ntoskrnl);
    }

    // This could happen if we are in file mode or for Win XP
    if (!windows->ntoskrnl) {

        windows->ntoskrnl = get_ntoskrnl_base(vmi, vmi->kpgd);

        // get KdVersionBlock/"_DBGKD_GET_VERSION64"->KernBase
        addr_t kdvb = 0, kernbase_offset = 0;
        if ( VMI_FAILURE == json_profile_lookup(vmi, "KdVersionBlock", NULL, &kdvb) )
            goto done;
        if ( VMI_FAILURE == json_profile_lookup(vmi, "_DBGKD_GET_VERSION64", "KernBase", &kernbase_offset) )
            goto done;

        dbprint(VMI_DEBUG_MISC, "**KdVersionBlock RVA 0x%lx. KernBase RVA: 0x%lx\n", kdvb, kernbase_offset);
        dbprint(VMI_DEBUG_MISC, "**KernBase PA=0x%"PRIx64"\n", windows->ntoskrnl);

        if (windows->ntoskrnl && kdvb && kernbase_offset) {
            if ( VMI_FAILURE == vmi_read_addr_pa(vmi, windows->ntoskrnl + kdvb + kernbase_offset, &windows->ntoskrnl_va) )
                goto done;

            if (!windows->ntoskrnl_va) {
                if ( VMI_FAILURE == vmi_read_32_pa(vmi, windows->ntoskrnl + kdvb + kernbase_offset, (uint32_t*)&windows->ntoskrnl_va) )
                    goto done;
            }

            if (!windows->ntoskrnl_va) {
                dbprint(VMI_DEBUG_MISC, "**failed to find Windows kernel VA via KdVersionBlock\n");
                goto done;
            }
        } else {
            dbprint(VMI_DEBUG_MISC, "**Failed to find required offsets and/or kernel base PA\n");
            goto done;
        }
    }

    dbprint(VMI_DEBUG_MISC, "**KernBase VA=0x%"PRIx64"\n", windows->ntoskrnl_va);

    // The system map seems to be good, lets grab all the required offsets
    if (!windows->pdbase_offset) {
        if (VMI_FAILURE == json_profile_lookup(vmi, "_KPROCESS", "DirectoryTableBase", &windows->pdbase_offset)) {
            goto done;
        }
    }
    if (!windows->tasks_offset) {
        if (VMI_FAILURE == json_profile_lookup(vmi, "_EPROCESS", "ActiveProcessLinks", &windows->tasks_offset)) {
            goto done;
        }
    }
    if (!windows->pid_offset) {
        if (VMI_FAILURE == json_profile_lookup(vmi, "_EPROCESS", "UniqueProcessId", &windows->pid_offset)) {
            goto done;
        }
    }
    if (!windows->pname_offset) {
        if (VMI_FAILURE == json_profile_lookup(vmi, "_EPROCESS", "ImageFileName", &windows->pname_offset)) {
            goto done;
        }
    }

    ret = VMI_SUCCESS;
    dbprint(VMI_DEBUG_MISC, "**init from JSON profile success\n");

done:
    return ret;

}

static status_t
init_from_json_profile(vmi_instance_t vmi)
{
    status_t ret = VMI_FAILURE;
    windows_instance_t windows = vmi->os_data;

    if ( windows->ntoskrnl && windows->ntoskrnl_va ) {
        ret = VMI_SUCCESS;
        goto done;
    }

    // try to find the kernel if we are not connecting to a file and the kernel pa/va were not already specified.
    if ( vmi->mode != VMI_FILE ) {
        switch ( vmi->page_mode ) {
            case VMI_PM_IA32E: {
                // MSR_SHADOW_GS_BASE - Model Specific Register (MSR) 0xC0000102 which the kernel initialises with the address of the processor’s KPCR.
                // (Intel’s label for this MSR is IA32_KERNEL_GS_BASE.)
                // Actually name seems wrong, since 'shadow' is part of currently loaded GS register that is unreachable for user. It can be and loaded by 'swapgs' instruction.
                // In case we are in user mode, IA32_KERNEL_GS_BASE handles kernel GS_BASE with KPCR
                // CS.L bit has no effect on KPCR and its location
                //
                // So in 64 bit Windows KPCR must be in MSR register 0xC0000101 ("GS shadow" here named GS_BASE)
                // or 0xC0000102 ("IA32_KERNEL_GS_BASE" here named MSR_SHADOW_GS_BASE)

                const reg_t kpcr_registers_to_try[]       = {  GS_BASE,   SHADOW_GS,   MSR_SHADOW_GS_BASE,   FS_BASE  };
#ifdef VMI_DEBUG
                const char *kpcr_registers_to_try_names[] = { "GS_BASE", "SHADOW_GS", "MSR_SHADOW_GS_BASE", "FS_BASE" };
#endif
                dbprint(VMI_DEBUG_MISC, "** (vmi->page_mode == VMI_PM_IA32E) Entering KPCR register selection loop...\n");
                {
                    size_t i = 0;
                    for (i = 0; i < sizeof(kpcr_registers_to_try)/sizeof(kpcr_registers_to_try[0]); ++i) {
                        dbprint(VMI_DEBUG_MISC, "** (vmi->page_mode == VMI_PM_IA32E) => Using kpcr_register_to_use=%s.\n", kpcr_registers_to_try_names[i]);

                        ret = init_from_json_profile_real(vmi, kpcr_registers_to_try[i]);
                        if ( VMI_FAILURE != ret )
                            goto done;

                        dbprint(VMI_DEBUG_MISC, "** Trying %s failed.\n", kpcr_registers_to_try_names[i]);
                    }
                }

                dbprint(VMI_DEBUG_MISC, "** KPCR register selection loop ended.\n");
                goto done;
            }

            case VMI_PM_LEGACY: /* Fall-through */
            case VMI_PM_PAE:
                dbprint(VMI_DEBUG_MISC, "** vmi->page_mode in {VMI_PM_LEGACY, VMI_PM_PAE} => Trying FS_BASE.\n");
                ret = init_from_json_profile_real(vmi, FS_BASE);
                goto done;

            default:
                dbprint(VMI_DEBUG_MISC, "** vmi->page_mode is unhandled, no KPCR init.\n");
                goto done;
        };
    } else {
        dbprint(VMI_DEBUG_MISC, "** Not retrieving KPCR via 'switch', setting kpcr_register_to_use to unused = 0 .\n");

        reg_t unused = 0;
        ret = init_from_json_profile_real(vmi, unused);
        goto done;
    }

done:
    if (VMI_SUCCESS == ret)
        ret = find_windows_version_from_json_profile(vmi);

    return ret;
}

static status_t
init_core(vmi_instance_t vmi)
{
    /* A live guest with paging disabled (e.g. still in its firmware or boot
     * loader) cannot be running the Windows kernel yet. Every method below
     * would fail, the KdDebuggerDataBlock search only after scanning all of
     * physical memory, so give up right away and let the caller retry once
     * the guest has booted. */
    if ( VMI_FILE != vmi->mode && VMI_PM_NONE == vmi->page_mode ) {
        errprint("Guest paging is disabled, the Windows kernel is not running yet; retry once the guest has booted\n");
        return VMI_FAILURE;
    }

    status_t ret = init_from_json_profile(vmi);

    if ( VMI_FAILURE == ret )
        ret = init_from_kdbg(vmi);

    return ret;
}

#ifdef ENABLE_JSON_PROFILES
/* The fields of a VAD node that do not depend on the layout of the tree. */
static status_t
windows_init_vad_node(vmi_instance_t vmi, struct windows_vad_info *vad)
{
    json_object *json = vmi_get_kernel_json(vmi);
    addr_t flags_offset = 0;
    size_t start_bit = 0, end_bit = 0;

    if (VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD", "FirstPrototypePte", &vad->first_prototype_pte) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD", "LastContiguousPte", &vad->last_contiguous_pte) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "StartingVpn", &vad->starting_vpn) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "EndingVpn", &vad->ending_vpn) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "u", &vad->flags) ||
            VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMVAD_FLAGS", "PrivateMemory", &flags_offset, &start_bit, &end_bit))
        return VMI_FAILURE;

    vad->flags += flags_offset;
    vad->flags_private_memory_mask = VMI_BIT_MASK(start_bit, end_bit - 1);

    return VMI_SUCCESS;
}

/* Windows 10+: _EPROCESS.VadRoot is an _RTL_AVL_TREE, the VPNs are 32-bit with their high bits in separate fields. */
static status_t
windows_init_vad_tree_win10(vmi_instance_t vmi, struct windows_vad_info *vad)
{
    if (VMI_FAILURE == json_profile_lookup(vmi, "_RTL_BALANCED_NODE", "Left", &vad->left) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_RTL_BALANCED_NODE", "Right", &vad->right))
        return VMI_FAILURE;

    vad->vpn_size = sizeof(uint32_t);

    if (VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "StartingVpnHigh", &vad->starting_vpn_high) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "EndingVpnHigh", &vad->ending_vpn_high)) {
        vad->starting_vpn_high = 0;
        vad->ending_vpn_high = 0;
    }

    return VMI_SUCCESS;
}

/* Windows 7: _EPROCESS.VadRoot is an _MM_AVL_TABLE, its root node is part of _EPROCESS and the tree hangs off it. */
static status_t
windows_init_vad_tree_win7(vmi_instance_t vmi, struct windows_vad_info *vad)
{
    if (VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "LeftChild", &vad->left) ||
            VMI_FAILURE == json_profile_lookup(vmi, "_MMVAD_SHORT", "RightChild", &vad->right))
        return VMI_FAILURE;

    vad->root_is_node = true;
    vad->vpn_size = sizeof(uint64_t);

    return VMI_SUCCESS;
}

/* Where the tree starts in the process and how a node links to its children. */
static status_t
windows_init_vad_tree(vmi_instance_t vmi, struct windows_vad_info *vad)
{
    addr_t root = 0;

    if (VMI_FAILURE == json_profile_lookup(vmi, "_EPROCESS", "VadRoot", &vad->eprocess_vadroot))
        return VMI_FAILURE;

    if (VMI_SUCCESS == json_profile_lookup(vmi, "_RTL_AVL_TREE", "Root", &root)) {
        vad->eprocess_vadroot += root;
        return windows_init_vad_tree_win10(vmi, vad);
    }

    if (VMI_SUCCESS == json_profile_lookup(vmi, "_MM_AVL_TABLE", "BalancedRoot", &root)) {
        vad->eprocess_vadroot += root;
        return windows_init_vad_tree_win7(vmi, vad);
    }

    return VMI_FAILURE;
}
#endif

/* Offsets needed to find the prototype PTE of a page whose PTE says "see the VAD".
 * Known layouts: Windows 7 (_MM_AVL_TABLE) and Windows 10+ (_RTL_AVL_TREE), 64-bit. */
static void
windows_init_vad(vmi_instance_t vmi)
{
#ifdef ENABLE_JSON_PROFILES
    windows_instance_t windows = vmi->os_data;
    struct windows_vad_info *vad = &windows->vad_info;

    if (VMI_PM_IA32E != vmi->page_mode)
        return;

    if (VMI_FAILURE == windows_init_vad_node(vmi, vad) || VMI_FAILURE == windows_init_vad_tree(vmi, vad))
        return;

    vad->supported = true;
    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: VAD offsets found, prototype PTEs given by the VAD can be resolved\n");
#endif
}

static status_t
windows_init_pte(vmi_instance_t vmi)
{
#ifdef ENABLE_JSON_PROFILES
    windows_instance_t windows = vmi->os_data;
    json_object *json = vmi_get_kernel_json(vmi);

    size_t start_bit, end_bit;

    if (VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_SOFTWARE", "Protection", 0, &start_bit, &end_bit)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MMPTE_SOFTWARE::Protection\" info\n");
        return VMI_FAILURE;
    }

    windows->pte_info.soft_prot_mask = VMI_BIT_MASK(start_bit, end_bit - 1);
    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: \"_MMPTE_SOFTWARE::Protection\" bitfield mask = 0x%.16"PRIx64"\n", windows->pte_info.soft_prot_mask);

    if (VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_SOFTWARE", "PageFileHigh", 0, &start_bit, &end_bit)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MMPTE_SOFTWARE::PageFileHigh\" info\n");
        return VMI_FAILURE;
    }

    windows->pte_info.soft_pagehigh_mask = VMI_BIT_MASK(start_bit, end_bit - 1);
    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: \"_MMPTE_SOFTWARE::PageFileHigh\" bitfield mask = 0x%.16"PRIx64"\n", windows->pte_info.soft_pagehigh_mask);

    if (VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_PROTOTYPE", "ProtoAddress", 0, &windows->pte_info.proto_protoaddr_start_bit, &end_bit)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MMPTE_PROTOTYPE::ProtoAddress\" info\n");
        return VMI_FAILURE;
    }

    windows->pte_info.proto_protoaddr_mask = VMI_BIT_MASK(windows->pte_info.proto_protoaddr_start_bit, end_bit - 1);
    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: \"_MMPTE_PROTOTYPE::ProtoAddress\" bitfield mask = 0x%.16"PRIx64"\n", windows->pte_info.proto_protoaddr_mask);

    if (VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_HARDWARE", "PageFrameNumber", 0, &windows->pte_info.hard_pfn_start_bit, 0)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MMPTE_HARDWARE::PageFrameNumber\" info\n");
        return VMI_FAILURE;
    }

    if (VMI_FAILURE == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_TRANSITION", "PageFrameNumber", 0, &windows->pte_info.trans_pfn_start_bit, 0)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MMPTE_TRANSITION::PageFrameNumber\" info\n");
        return VMI_FAILURE;
    }

    // The SwizzleBit field for _MMPTE_PROTOTYPE, _MMPTE_SOFTWARE and _MMPTE_TRANSITION is the same
    // due to simple logic of MiSwizzleInvalidPte()
    if (VMI_SUCCESS == vmi_get_bitfield_offset_and_size_from_json(vmi, json, "_MMPTE_PROTOTYPE", "SwizzleBit", 0, &start_bit, &end_bit)) {
        windows->pte_info.swizzle_mask = VMI_BIT_MASK(start_bit, end_bit - 1);
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: \"_MMPTE_PROTOTYPE::SwizzleBit\" bitfield mask = 0x%.16"PRIx64"\n", windows->pte_info.swizzle_mask);
    }

    size_t mi_state_address;
    if (VMI_SUCCESS == vmi_translate_ksym2v(vmi, "MiState", &mi_state_address)) {

        addr_t offset_hardware;
        addr_t offset_invalid_pte_mask;

        if (VMI_FAILURE == vmi_get_struct_member_offset_from_json(vmi, json, "_MI_SYSTEM_INFORMATION", "Hardware", &offset_hardware)) {
            dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to get \"_MI_SYSTEM_INFORMATION::Hardware\" offset\n");
            return VMI_FAILURE;
        }

        if (VMI_SUCCESS == vmi_get_struct_member_offset_from_json(vmi, json, "_MI_HARDWARE_STATE", "InvalidPteMask", &offset_invalid_pte_mask)) {

            if (VMI_FAILURE == vmi_read_64_va(vmi, mi_state_address + offset_hardware + offset_invalid_pte_mask, 0, &windows->pte_info.invalid_pte_mask)) {
                dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: unable to read \"InvalidPteMask\" value\n");
                return VMI_FAILURE;
            }

            dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: \"InvalidPteMask\" value = 0x%.16"PRIx64"\n", windows->pte_info.invalid_pte_mask);

            windows->pte_info.proto_invalid_mask = ~(windows->pte_info.invalid_pte_mask >> windows->pte_info.proto_protoaddr_start_bit);
            windows->pte_info.trans_invalid_mask = ~((windows->pte_info.invalid_pte_mask >> windows->pte_info.trans_pfn_start_bit) << vmi->page_shift);
        }
    }

    static size_t maxphysaddr = 45;

    windows->pte_info.hard_pfn_mask = VMI_BIT_MASK(0, maxphysaddr - 1);
    windows->pte_info.hard_pfn_mask ^= VMI_BIT_MASK(0, windows->pte_info.hard_pfn_start_bit - 1);

    windows->pte_info.trans_pfn_mask = VMI_BIT_MASK(0, maxphysaddr - 1);
    windows->pte_info.trans_pfn_mask ^= VMI_BIT_MASK(0, windows->pte_info.trans_pfn_start_bit - 1);
    assert(windows->pte_info.trans_pfn_mask == 0x1ffffffff000);

    assert(windows->pte_info.swizzle_mask == 0 || windows->pte_info.swizzle_mask == 0x10);

    windows->pte_info.proto_vad_pte = vmi->page_mode == VMI_PM_IA32E ? 0xffffffff0000 : 0xffffffff;

    return VMI_SUCCESS;
#else
    dbprint(VMI_DEBUG_MISC, "Need ENABLE_JSON_PROFILES for windows_init_pte\n");
    return VMI_FAILURE;
#endif
}

/* Is va in the kernel half of the guest address space? Before the page mode
 * is known the guest is assumed to be 64-bit. */
bool
windows_is_kernel_address(
    vmi_instance_t vmi,
    addr_t va)
{
    if (VMI_PM_LEGACY == vmi->page_mode || VMI_PM_PAE == vmi->page_mode)
        return va >= 0x80000000ULL && va < 0x100000000ULL;
    return (va >> 47) == 0x1ffff;
}

/* Gets the CR3 of a vCPU to use during the init phase.
 * Normally this is the CR3 of vCPU 0. But with KVA shadowing a vCPU that is running user code
 * uses a page table without kernel mappings, so the kernel cannot be found with it (LibVMI would
 * then fall back to searching all of physical memory, which can take minutes). So if vCPU 0 is
 * running user code, prefer the CR3 of a vCPU that is running kernel code. */
static status_t
get_vcpu_kernel_cr3(
    vmi_instance_t vmi,
    addr_t *cr3_out)
{
    reg_t cr3 = 0, rip = 0;
    unsigned int vcpu, num_vcpus;

    if ( VMI_FAILURE == driver_get_vcpureg(vmi, &cr3, CR3, 0) )
        return VMI_FAILURE;

    /* RIP in the kernel half of the address space: vCPU 0 is already running kernel code */
    if ( VMI_SUCCESS == driver_get_vcpureg(vmi, &rip, RIP, 0) && windows_is_kernel_address(vmi, rip) ) {
        *cr3_out = cr3;
        return VMI_SUCCESS;
    }

    num_vcpus = vmi_get_num_vcpus(vmi);
    for (vcpu = 1; vcpu < num_vcpus; ++vcpu) {
        reg_t other_cr3 = 0;
        if ( VMI_SUCCESS == driver_get_vcpureg(vmi, &rip, RIP, vcpu) && windows_is_kernel_address(vmi, rip) &&
                VMI_SUCCESS == driver_get_vcpureg(vmi, &other_cr3, CR3, vcpu) && other_cr3 ) {
            dbprint(VMI_DEBUG_MISC, "--vCPU 0 is running user code, using the CR3 of vCPU %u\n", vcpu);
            cr3 = other_cr3;
            break;
        }
    }

    *cr3_out = cr3;
    return VMI_SUCCESS;
}

/* The CR3 taken at the start of the init phase can go stale: the KdDebuggerDataBlock
 * search can take a while on a running guest, and if that CR3 belonged to a process that
 * exits in the meantime, its top level page table is freed and reused, so every later
 * translation fails. Make sure vmi->kpgd still maps kva to kpa, otherwise take the
 * current CR3 of a vCPU that does. */
status_t
windows_refresh_init_cr3(
    vmi_instance_t vmi,
    addr_t kva,
    addr_t kpa)
{
    addr_t pa = 0;
    unsigned int vcpu, num_vcpus = vmi_get_num_vcpus(vmi);

    if ( VMI_SUCCESS == vmi_pagetable_lookup(vmi, vmi->kpgd, kva, &pa) && pa == kpa )
        return VMI_SUCCESS;

    for (vcpu = 0; vcpu < num_vcpus; ++vcpu) {
        reg_t cr3 = 0;
        if ( VMI_SUCCESS == driver_get_vcpureg(vmi, &cr3, CR3, vcpu) && cr3 &&
                VMI_SUCCESS == vmi_pagetable_lookup(vmi, cr3, kva, &pa) && pa == kpa ) {
            dbprint(VMI_DEBUG_MISC, "--init CR3 0x%"PRIx64" is stale, using the CR3 of vCPU %u (0x%"PRIx64")\n",
                    vmi->kpgd, vcpu, (addr_t)cr3);
            vmi->kpgd = cr3;
            return VMI_SUCCESS;
        }
    }

    return VMI_FAILURE;
}

status_t
windows_init(vmi_instance_t vmi, GHashTable *config)
{
    status_t status = VMI_FAILURE;
    windows_instance_t windows = NULL;
    os_interface_t os_interface = NULL;
    status_t real_kpgd_found = VMI_FAILURE;

    if (!config) {
        errprint("VMI_ERROR: No config table found\n");
        return VMI_FAILURE;
    }

    if (vmi->os_data != NULL) {
        errprint("VMI_ERROR: os data already initialized, resetting\n");
        bzero(vmi->os_data, sizeof(struct windows_instance));
    } else {
        vmi->os_data = g_try_malloc0(sizeof(struct windows_instance));
        if ( !vmi->os_data )
            return VMI_FAILURE;
    }

    windows = vmi->os_data;
    windows->version = VMI_OS_WINDOWS_UNKNOWN;

    g_hash_table_foreach(config, (GHFunc)windows_read_config_ghashtable_entries, vmi);

    /* Need to provide this functions so that find_page_mode will work */
    os_interface = g_try_malloc0(sizeof(struct os_interface));
    if ( !os_interface )
        goto done;

    bzero(os_interface, sizeof(struct os_interface));
    os_interface->os_get_kernel_struct_offset = windows_get_kernel_struct_offset;
    os_interface->os_get_offset = windows_get_offset;
    os_interface->os_pid_to_pgd = windows_pid_to_pgd;
    os_interface->os_pgd_to_pid = windows_pgd_to_pid;
    os_interface->os_ksym2v = windows_kernel_symbol_to_address;
    os_interface->os_usym2rva = windows_export_to_rva;
    os_interface->os_v2sym = windows_rva_to_export;
    os_interface->os_v2ksym = windows_address_to_kernel_symbol;
    os_interface->os_read_unicode_struct = windows_read_unicode_struct;
    os_interface->os_read_unicode_struct_pm = windows_read_unicode_struct_pm;
    os_interface->os_teardown = windows_teardown;

    vmi->os_interface = os_interface;

    if (VMI_FAILURE == check_pdbase_offset(vmi))
        goto done;

    /* At this point we still don't have a directory table base,
     * so first we try to get it via the driver (fastest way).
     * If the driver gets us a dtb, it will be used _only_ during the init phase,
     * and will be replaced by the real kpgd later. */
    if ( !vmi->kpgd ) {
        if ( VMI_FAILURE == get_vcpu_kernel_cr3(vmi, &vmi->kpgd)) {
            if (VMI_FAILURE == get_kpgd_method2(vmi)) {
                errprint("Could not get kpgd, will not be able to determine page mode\n");
                goto done;
            } else {
                real_kpgd_found = VMI_SUCCESS;
            }
        }
    }

    if (VMI_FAILURE == init_core(vmi))
        goto done;

    if (VMI_PM_UNKNOWN == vmi->page_mode) {
        if (VMI_FAILURE == find_page_mode(vmi)) {
            errprint("Failed to find correct page mode.\n");
            goto done;
        }
    }

    if (VMI_SUCCESS == windows_init_pte(vmi)) {
        vmi->os_interface->os_pte_to_paddr = windows_pte_to_paddr;
        windows_init_vad(vmi);
    }

    if (VMI_SUCCESS == real_kpgd_found) {
        status = VMI_SUCCESS;
        goto done;
    }

    if ( VMI_SUCCESS == get_kpgd_from_json_profile(vmi) ) {
        dbprint(VMI_DEBUG_MISC, "--kpgd from JSON profile success\n");
        status = VMI_SUCCESS;
        goto done;
    }

    /* If we have a dtb via the driver we need to get the real kpgd */
    if (VMI_SUCCESS == get_kpgd_method0(vmi)) {
        dbprint(VMI_DEBUG_MISC, "--kpgd method0 success\n");
        status = VMI_SUCCESS;
        goto done;
    }
    if (VMI_SUCCESS == get_kpgd_method1(vmi)) {
        dbprint(VMI_DEBUG_MISC, "--kpgd method1 success\n");
        status = VMI_SUCCESS;
        goto done;
    }

    if (VMI_SUCCESS == get_kpgd_method2(vmi)) {
        dbprint(VMI_DEBUG_MISC, "--kpgd method2 success\n");
        status = VMI_SUCCESS;
        goto done;
    }

    vmi->kpgd = 0;
    errprint("Failed to find kernel page directory.\n");

done:
    if ( VMI_FAILURE == status )
        windows_teardown(vmi);
    else
        vmi->x86.transition_pages = true;

    return status;
}

status_t windows_teardown(vmi_instance_t vmi)
{

    status_t ret = VMI_SUCCESS;
    windows_instance_t windows = vmi->os_data;

    if (!windows) {
        goto done;
    }

    g_free(vmi->os_data);
    vmi->os_data = NULL;
    vmi->kpgd = 0;

done:
    return ret;
}
