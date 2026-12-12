/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
 *
 * Copyright (C) 2011 Sandia National Laboratories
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
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include <libvmi/x86.h>

#include "driver/driver_wrapper.h"

status_t
windows_kernel_symbol_to_address(
    vmi_instance_t vmi,
    const char *symbol,
    addr_t *kernel_base_address,
    addr_t *address)
{
    status_t ret = VMI_FAILURE;
    addr_t rva = 0;
    windows_instance_t windows = vmi->os_data;

    if (windows == NULL || !windows->ntoskrnl_va) {
        goto exit;
    }

    dbprint(VMI_DEBUG_MISC, "--windows symbol lookup (%s)\n", symbol);

    if (VMI_SUCCESS == json_profile_lookup(vmi, symbol, NULL, &rva)) {
        *address = windows->ntoskrnl_va + rva;
        dbprint(VMI_DEBUG_MISC, "--got symbol from JSON profile (%s --> 0x%.16"PRIx64").\n",
                symbol, *address);
        ret = VMI_SUCCESS;
        goto success;
    }

    if (VMI_SUCCESS == windows_kdbg_lookup(vmi, symbol, address)) {
        dbprint(VMI_DEBUG_MISC, "--got symbol from kdbg (%s --> 0x%"PRIx64").\n", symbol, *address);
        ret = VMI_SUCCESS;
        goto success;
    }

    dbprint(VMI_DEBUG_MISC, "--kdbg lookup failed\n");
    dbprint(VMI_DEBUG_MISC, "--trying kernel PE export table\n");

    /* check exports */
    ACCESS_CONTEXT(ctx,
                   .pm = vmi->page_mode,
                   .translate_mechanism = VMI_TM_PROCESS_PID,
                   .addr = windows->ntoskrnl_va);

    if (VMI_SUCCESS == windows_export_to_rva(vmi, &ctx, symbol, &rva)) {
        *address = windows->ntoskrnl_va + rva;
        dbprint(VMI_DEBUG_MISC, "--got symbol from PE export table (%s --> 0x%.16"PRIx64").\n",
                symbol, *address);
        ret = VMI_SUCCESS;
        goto success;
    }

    dbprint(VMI_DEBUG_MISC, "--kernel PE export table failed\n");

    goto exit;

success:
    if (kernel_base_address) {
        *kernel_base_address = windows->ntoskrnl_va;
    }

exit:
    return ret;
}

/* finds kernel symbol for address, needs vmi_init(..) with VMI_INIT_V2SYM flag */
char*
windows_address_to_kernel_symbol(
    vmi_instance_t vmi,
    addr_t address,
    const access_context_t* UNUSED(ctx))
{
    /* compute relative address */
    windows_instance_t windows = vmi->os_data;
    if (windows == NULL || !windows->ntoskrnl_va) {
        return NULL;
    }
    addr_t rva = address - windows->ntoskrnl_va;

    /* symbol lookup */
    const char* symbol = NULL;
#ifdef ENABLE_JSON_PROFILES
    if (vmi->json.reverse_symbol_table == NULL) {
        dbprint(VMI_DEBUG_MISC, "Address to symbol translation not initialized (set VMI_INIT_V2SYM)\n");
        return NULL;
    }
    symbol = g_hash_table_lookup(vmi->json.reverse_symbol_table, GINT_TO_POINTER(rva));
#else
    dbprint(VMI_DEBUG_MISC, "Need ENABLE_JSON_PROFILES for windows_address_to_kernel_symbol\n");
#endif
    return symbol != NULL ? strdup(symbol) : NULL;
}

/* finds the address of the page global directory for a given pid */
status_t
windows_pid_to_pgd(
    vmi_instance_t vmi,
    vmi_pid_t pid,
    addr_t *dtb)
{
    status_t ret = VMI_FAILURE;
    addr_t eprocess = 0;
    int tasks_offset = 0;
    int pdbase_offset = 0;
    windows_instance_t windows = vmi->os_data;

    if (!vmi->os_data)
        return VMI_FAILURE;

    tasks_offset = windows->tasks_offset;
    pdbase_offset = windows->pdbase_offset;

    /* first we need a pointer to this pid's EPROCESS struct */
    eprocess = windows_find_eprocess_list_pid(vmi, pid);
    if (!eprocess) {
        errprint("Could not find EPROCESS struct for pid = %d.\n", pid);
        goto error_exit;
    }

    /* now follow the pointer to the memory descriptor and grab the pgd value */
    ret = vmi_read_addr_va(vmi, eprocess + pdbase_offset - tasks_offset, 0, dtb);

error_exit:
    return ret;
}

status_t
windows_pgd_to_pid(
    vmi_instance_t vmi,
    addr_t pgd,
    vmi_pid_t *pid)
{
    status_t ret = VMI_FAILURE;
    addr_t eprocess = 0;
    int tasks_offset = 0;
    int pid_offset = 0;
    windows_instance_t windows = vmi->os_data;

    if (!vmi->os_data)
        return VMI_FAILURE;

    tasks_offset = windows->tasks_offset;
    pid_offset = windows->pid_offset;

    /* first we need a pointer to this pgd's EPROCESS struct */
    eprocess = windows_find_eprocess_list_pgd(vmi, pgd);
    if (!eprocess) {
        errprint("Could not find EPROCESS struct for pgd = 0x%"PRIx64".\n", pgd);
        goto error_exit;
    }

    /* now follow the pointer to the memory descriptor and grab the pgd value */
    ret = vmi_read_32_va(vmi, eprocess + pid_offset - tasks_offset, 0,
                         (uint32_t*)pid);

error_exit:
    return ret;
}

#define WINDOWS_VAD_MAX_DEPTH 64

/* Reads the first and the last page of the range a VAD node covers. */
static status_t
windows_vad_node_range(
    vmi_instance_t vmi,
    const struct windows_vad_info *vad,
    addr_t node,
    uint64_t *start,
    uint64_t *end)
{
    uint8_t high = 0;

    *start = 0;
    *end = 0;

    if (VMI_FAILURE == vmi_read_va(vmi, node + vad->starting_vpn, 0, vad->vpn_size, start, NULL) ||
            VMI_FAILURE == vmi_read_va(vmi, node + vad->ending_vpn, 0, vad->vpn_size, end, NULL))
        return VMI_FAILURE;

    if (!vad->starting_vpn_high)
        return VMI_SUCCESS;

    if (VMI_FAILURE == vmi_read_8_va(vmi, node + vad->starting_vpn_high, 0, &high))
        return VMI_FAILURE;
    *start |= (uint64_t)high << 32;

    if (VMI_FAILURE == vmi_read_8_va(vmi, node + vad->ending_vpn_high, 0, &high))
        return VMI_FAILURE;
    *end |= (uint64_t)high << 32;

    return VMI_SUCCESS;
}

/* Finds the VAD node of a process that covers a page, and the first page of that node's range. */
static status_t
windows_vad_find_node(
    vmi_instance_t vmi,
    const struct windows_vad_info *vad,
    addr_t eprocess,
    addr_t vpn,
    addr_t *vad_node,
    uint64_t *vad_start)
{
    addr_t root = eprocess + vad->eprocess_vadroot;
    addr_t node = 0;
    int depth = 0;

    /* A root node embedded in the process covers nothing: the tree is its right child. */
    if (VMI_FAILURE == vmi_read_addr_va(vmi, vad->root_is_node ? root + vad->right : root, 0, &node))
        return VMI_FAILURE;

    while (node && depth++ < WINDOWS_VAD_MAX_DEPTH) {
        uint64_t start, end;
        addr_t next_offset;

        if (VMI_FAILURE == windows_vad_node_range(vmi, vad, node, &start, &end))
            return VMI_FAILURE;

        if (vpn < start)
            next_offset = vad->left;
        else if (vpn > end)
            next_offset = vad->right;
        else {
            *vad_node = node;
            *vad_start = start;
            return VMI_SUCCESS;
        }

        if (VMI_FAILURE == vmi_read_addr_va(vmi, node + next_offset, 0, &node))
            return VMI_FAILURE;
    }

    return VMI_FAILURE;
}

/* Gives the address of the prototype PTE of the page_index-th page of the range of a VAD node. */
static status_t
windows_vad_node_prototype_pte(
    vmi_instance_t vmi,
    const struct windows_vad_info *vad,
    addr_t node,
    uint64_t page_index,
    addr_t *vaddr_proto)
{
    uint64_t flags = 0;
    addr_t first = 0, last = 0;

    /* A private region has a short VAD, without prototype PTEs. */
    if (VMI_FAILURE == vmi_read_64_va(vmi, node + vad->flags, 0, &flags) ||
            (flags & vad->flags_private_memory_mask))
        return VMI_FAILURE;

    if (VMI_FAILURE == vmi_read_addr_va(vmi, node + vad->first_prototype_pte, 0, &first) ||
            VMI_FAILURE == vmi_read_addr_va(vmi, node + vad->last_contiguous_pte, 0, &last))
        return VMI_FAILURE;

    first += page_index * sizeof(uint64_t);

    /* must be an entry of an array of PTEs in kernel memory */
    if (!VMI_GET_BIT(first, 47) || (first & 7) || first > last)
        return VMI_FAILURE;

    *vaddr_proto = first;
    return VMI_SUCCESS;
}

/*
 * Finds the address of the prototype PTE of a page of a mapped view from the VAD that covers it,
 * for a PTE that holds no pointer of its own ("prototype from VAD").
 */
static status_t
windows_vad_prototype_pte(
    vmi_instance_t vmi,
    const page_info_t *info,
    addr_t *vaddr_proto)
{
    windows_instance_t windows = vmi->os_data;
    struct windows_vad_info *vad = &windows->vad_info;
    status_t ret = VMI_FAILURE;
    addr_t eprocess, node = 0;
    addr_t vpn = info->vaddr >> 12;
    uint64_t start = 0;

    /* Only user addresses have VADs. The reads below are of kernel memory. */
    if (!vad->supported || vad->in_lookup || VMI_GET_BIT(info->vaddr, 47))
        return VMI_FAILURE;

    vad->in_lookup = true;

    /* returns the address of the process list entry of the process */
    eprocess = windows_find_eprocess_list_pgd(vmi, info->pt);
    if (eprocess && VMI_SUCCESS == windows_vad_find_node(vmi, vad, eprocess - windows->tasks_offset, vpn, &node, &start))
        ret = windows_vad_node_prototype_pte(vmi, vad, node, vpn - start, vaddr_proto);

    vad->in_lookup = false;
    return ret;
}

/*
 * Resolves a PTE that points to a prototype PTE: translates the pointer, reads the prototype PTE
 * and decodes that in the PTE's place.
 */
static status_t
windows_prototype_pte_to_paddr(
    vmi_instance_t vmi,
    page_info_t *info,
    addr_t pte_value)
{
    windows_instance_t windows = vmi->os_data;

    addr_t vaddr_proto = (pte_value & windows->pte_info.proto_protoaddr_mask) >> windows->pte_info.proto_protoaddr_start_bit;

    if (vaddr_proto == windows->pte_info.proto_vad_pte) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE (VAD), vaddr_proto = 0x%.16"PRIx64"\n", vaddr_proto);
        /* The PTE holds no pointer: the prototype PTE is the one the VAD gives for this page. */
        if (VMI_FAILURE == windows_vad_prototype_pte(vmi, info, &vaddr_proto)) {
            vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_PROTOTYPE_PTE;
            return VMI_FAILURE;
        }
    } else if (windows->pte_info.swizzle_mask && !(pte_value & windows->pte_info.swizzle_mask)) {
        vaddr_proto &= windows->pte_info.proto_invalid_mask;
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE vaddr (unswizzled) = 0x%.16"PRIx64"\n", vaddr_proto);
    }

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE vaddr = 0x%.16"PRIx64"\n", vaddr_proto);

    page_info_t p_info = {0};

    /* Prototype PTEs live in paged pool. The caller's page table may be the user-mode one of a
     * process under KVA shadowing, which has no kernel mappings: use the kernel's. */
    addr_t pt_proto = vmi->kpgd ? vmi->kpgd : info->pt;

    if (VMI_FAILURE == vmi->arch_interface.lookup[info->pm](vmi, info->npt, info->npm, pt_proto, vaddr_proto, &p_info)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: failed to translate Prototype PTE pointer, vaddr_proto = 0x%.16"PRIx64"\n", vaddr_proto);
        vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_PROTOTYPE_PTE;
        return VMI_FAILURE;
    }

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE paddr = 0x%.16"PRIx64"\n", p_info.paddr);

    addr_t value_proto;
    if (VMI_FAILURE == vmi_read_64_pa(vmi, p_info.paddr, &value_proto)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: failed to read Prototype PTE value paddr = 0x%.16"PRIx64"\n", p_info.paddr);
        vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_PROTOTYPE_PTE;
        return VMI_FAILURE;
    }

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE value = 0x%.16"PRIx64"\n", value_proto);

    /* The value just read is the prototype PTE itself: remember the PTE that pointed to it, so that
     * a prototype bit in it means "subsection" (file-backed) and not another pointer to follow. */
    vmi->arch_interface.set_pte_values[info->pm](info, value_proto, pte_value);
    if (VMI_FAILURE == windows_pte_to_paddr(vmi, info)) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: failed to translate Prototype PTE value = 0x%.16"PRIx64"\n", value_proto);
        return VMI_FAILURE;
    }

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Prototype PTE final paddr = 0x%.16"PRIx64"\n", info->paddr);
    return VMI_SUCCESS;
}

status_t windows_pte_to_paddr(
    vmi_instance_t vmi,
    page_info_t *info)
{
    windows_instance_t windows = vmi->os_data;

    addr_t pte_value, pte_value_prev;
    vmi->arch_interface.get_pte_values[info->pm](info, &pte_value, &pte_value_prev);

    bool is_inside_proto = PROTOTYPE(pte_value_prev);

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: PTE value = 0x%.16"PRIx64", is_inside_proto = %d\n", pte_value, is_inside_proto);

    if (pte_value == 0) {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Zero PTE\n");
        vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_NOT_PRESENT;
        return VMI_FAILURE;
    }

    if (PRESENT(pte_value)) {
        addr_t pfn = (pte_value & windows->pte_info.hard_pfn_mask) >> windows->pte_info.hard_pfn_start_bit;
        info->paddr = (pfn << vmi->page_shift) | (info->vaddr & (vmi->page_size - 1));

        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Valid PTE pfn = 0x%.16"PRIx64", paddr = 0x%.16"PRIx64"\n", pfn, info->paddr);
        return VMI_SUCCESS;
    }

    /* A transition PTE has the prototype bit clear. With it set, bit 11 belongs to another format. */
    if (TRANSITION(pte_value) && !PROTOTYPE(pte_value)) {
        addr_t pfn = (pte_value & windows->pte_info.trans_pfn_mask) >> windows->pte_info.trans_pfn_start_bit;
        info->paddr = (pfn << vmi->page_shift) | (info->vaddr & (vmi->page_size - 1));

        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Transition PTE pfn = 0x%.16"PRIx64", paddr = 0x%.16"PRIx64"\n", pfn, info->paddr);

        if (windows->pte_info.swizzle_mask && !(pte_value & windows->pte_info.swizzle_mask)) {
            info->paddr &= windows->pte_info.trans_invalid_mask;
            dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Transition PTE paddr (unswizzled) = 0x%.16"PRIx64"\n", info->paddr);
        }

        return VMI_SUCCESS;
    }

    if (is_inside_proto) {

        if (PROTOTYPE(pte_value)) {
            dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Subsection PTE\n");
            // content in file
            vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_IN_FILE;
            return VMI_FAILURE;
        }

        if (!(pte_value & windows->pte_info.soft_pagehigh_mask)) {
            dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Demand zero PTE\n");
            vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_DEMAND_ZERO;
            return VMI_FAILURE;
        }

        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Pagefile PTE\n");
        // content in pagefile
        vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_IN_PAGEFILE;
        return VMI_FAILURE;
    }

    if (PROTOTYPE(pte_value))
        return windows_prototype_pte_to_paddr(vmi, info, pte_value);

    if (pte_value & windows->pte_info.soft_pagehigh_mask)  {
        dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Pagefile PTE\n");
        // content in pagefile
        vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_IN_PAGEFILE;
        return VMI_FAILURE;
    }

    dbprint(VMI_DEBUG_PTERESOLVE, "--PTEResolve: Hardware PTE (VAD)");
    // TODO: implement VAD PTE resolving
    vmi->last_pagetable_lookup_fault.reason = VMI_PTLOOKUP_FAULT_DEMAND_ZERO;
    return VMI_FAILURE;
}