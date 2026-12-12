/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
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

#ifndef OS_WINDOWS_H_
#define OS_WINDOWS_H_

#include "private.h"

struct windows_pte_info {

    size_t proto_vad_pte;

    uint64_t soft_prot_mask;
    uint64_t soft_pagehigh_mask;

    size_t hard_pfn_start_bit;
    uint64_t hard_pfn_mask;

    size_t trans_pfn_start_bit;
    uint64_t trans_pfn_mask;

    size_t proto_protoaddr_start_bit;
    uint64_t proto_protoaddr_mask;

    uint64_t swizzle_mask;

    uint64_t invalid_pte_mask;
    uint64_t proto_invalid_mask;
    uint64_t trans_invalid_mask;
};

/* Where to find, in the VAD tree of a process, the prototype PTEs of a mapped view */
struct windows_vad_info {

    bool supported; /**< the fields below are known */

    bool root_is_node; /**< the root is a node embedded in _EPROCESS (Windows 7), not a pointer to one */

    addr_t eprocess_vadroot;

    addr_t left;
    addr_t right;

    addr_t starting_vpn;
    addr_t ending_vpn;
    size_t vpn_size;
    addr_t starting_vpn_high; /**< 0 if there is none */
    addr_t ending_vpn_high;

    addr_t flags;
    uint64_t flags_private_memory_mask;

    addr_t first_prototype_pte;
    addr_t last_contiguous_pte;

    bool in_lookup; /**< a VAD lookup is in progress (its own reads must not start another) */
};

struct windows_instance {

    addr_t ntoskrnl; /**< base phys address for ntoskrnl image */

    addr_t ntoskrnl_va; /**< virtual address for ntoskrnl image */

    addr_t kdbg_va; /**< virtual address of the KdDebuggerDataBlock */

    bool kdbg_encoded; /**< KdDebuggerDataBlock is stored encoded (Windows 10+) */

    uint8_t kdbg_decode_rot; /**< rotation of the KdDebuggerDataBlock encoding */

    uint64_t kdbg_decode_xor; /**< constant term of the KdDebuggerDataBlock encoding */

    addr_t sysproc; /**< physical address for the system process */

    uint64_t tasks_offset; /**< EPROCESS->ActiveProcessLinks */

    uint64_t pdbase_offset; /**< EPROCESS->Pcb.DirectoryTableBase */

    uint64_t pid_offset; /**< EPROCESS->UniqueProcessId */

    uint64_t kpcr_offset; /**< KiInitialPCR (ntoskrnl + offset) */

    uint64_t kdbg_offset; /**< KdDebuggerDataBlock (ntoskrnl + offset) */

    uint64_t pname_offset; /**< EPROCESS->ImageFileName */

    uint16_t build; /**< Windows build number */

    win_ver_t version; /**< version of Windows */

    uint16_t major; /**< Windows major number */

    uint16_t minor; /**< Windows minor number */

    struct windows_pte_info pte_info; /**< some PTE offsets and bitwise masks */

    struct windows_vad_info vad_info; /**< VAD offsets, for prototype PTEs given by the VAD */

    addr_t user_pdbase_offset; /**< _KPROCESS.UserDirectoryTableBase (KVA shadowing), 0 if not known */
};
typedef struct windows_instance *windows_instance_t;

status_t windows_init(vmi_instance_t instance, GHashTable *config);

status_t windows_pid_to_pgd(vmi_instance_t vmi, vmi_pid_t pid, addr_t *dtb);
status_t windows_pgd_to_pid(vmi_instance_t vmi, addr_t pgd, vmi_pid_t *pid);

status_t windows_pte_to_paddr(vmi_instance_t vmi, page_info_t *info);

status_t
windows_kernel_symbol_to_address(vmi_instance_t vmi, const char *symbol,
                                 addr_t *kernel_base_address, addr_t *address);

char*
windows_address_to_kernel_symbol(vmi_instance_t vmi, addr_t address,
                                 const access_context_t *ctx);

status_t windows_get_kernel_struct_offset(vmi_instance_t vmi,
        const char*  symbol, const char* member, addr_t *addr);

status_t
windows_export_to_rva(vmi_instance_t vmi, const access_context_t *ctx,
                      const char *symbol, addr_t *rva);
char*
windows_rva_to_export(vmi_instance_t vmi, addr_t rva, const access_context_t *ctx);

status_t windows_teardown(vmi_instance_t vmi);

typedef int (*check_magic_func)(uint32_t);
uint64_t find_pname_offset(vmi_instance_t vmi, check_magic_func check);
addr_t windows_find_eprocess(vmi_instance_t instance, const char *name);
addr_t eprocess_list_search(vmi_instance_t vmi, addr_t list_head, int offset, size_t len, void *value);
addr_t windows_find_eprocess_list_pid(vmi_instance_t vmi, vmi_pid_t pid);
addr_t windows_find_eprocess_list_pgd(vmi_instance_t vmi, addr_t pgd);

status_t init_from_kdbg(vmi_instance_t vmi);
status_t windows_refresh_init_cr3(vmi_instance_t vmi, addr_t kva, addr_t kpa);
bool windows_is_kernel_address(vmi_instance_t vmi, addr_t va);
win_ver_t pe2version(vmi_instance_t vmi, addr_t kernbase_pa, uint16_t *major, uint16_t *minor);
status_t windows_kdbg_lookup(vmi_instance_t vmi, const char *symbol, addr_t *address);

unicode_string_t *windows_read_unicode_struct(vmi_instance_t vmi, const access_context_t *ctx);

unicode_string_t *windows_read_unicode_struct_pm( vmi_instance_t vmi, const access_context_t *ctx, page_mode_t page_mode );

#endif /* OS_WINDOWS_H_ */
