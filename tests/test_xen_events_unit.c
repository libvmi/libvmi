/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
 *
 * Copyright 2026 VMITools Project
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

#include <config.h>
#include <stdlib.h>
#include <string.h>
#include <libvmi/libvmi.h>
#include "check_tests.h"
#include "test_helpers.h"

#ifdef ENABLE_XEN
#include <libvmi/driver/xen/xen_private.h>
#include <libvmi/driver/xen/xen_events_private.h>

extern status_t xen_set_mem_access_range(vmi_instance_t vmi, addr_t gpfn_start, addr_t gpfn_end,
        vmi_mem_access_t page_access_flag, uint16_t altp2m_idx);
extern status_t xen_set_reg_access(vmi_instance_t vmi, reg_event_t *event);
extern status_t xen_start_single_step(vmi_instance_t vmi, single_step_event_t *event);
extern status_t process_requests_7(vmi_instance_t vmi, uint32_t *requests_processed);

static int g_mock_rc = 0;

static int mock_xc_monitor_write_ctrlreg(xc_interface *xch, uint32_t dom, uint16_t index,
        bool enable, bool sync, bool onchangeonly)
{
    (void)xch;
    (void)dom;
    (void)index;
    (void)enable;
    (void)sync;
    (void)onchangeonly;
    return g_mock_rc;
}

static int mock_xc_monitor_mov_to_msr(xc_interface *xch, uint32_t dom, bool enable, bool extended_capture)
{
    (void)xch;
    (void)dom;
    (void)enable;
    (void)extended_capture;
    return g_mock_rc;
}

static int mock_xc_set_mem_access(xc_interface *xch, uint32_t dom, xenmem_access_t access,
                                  uint64_t first_pfn, uint32_t nr)
{
    (void)xch;
    (void)dom;
    (void)access;
    (void)first_pfn;
    (void)nr;
    return g_mock_rc;
}

static int mock_xc_domain_debug_control(xc_interface *xch, uint32_t dom, uint32_t op, uint32_t vcpu)
{
    (void)xch;
    (void)dom;
    (void)op;
    (void)vcpu;
    return g_mock_rc;
}

static int mock_xc_altp2m_set_mem_access(xc_interface *xch, uint32_t dom, uint16_t view_id,
        uint64_t gfn, xenmem_access_t access)
{
    (void)xch;
    (void)dom;
    (void)view_id;
    (void)gfn;
    (void)access;
    return g_mock_rc;
}

static int mock_xc_altp2m_set_mem_access_multi(xc_interface *xch, uint32_t dom, uint16_t view_id,
        uint8_t *access, uint64_t *gfns, uint32_t nr)
{
    (void)xch;
    (void)dom;
    (void)view_id;
    (void)access;
    (void)gfns;
    (void)nr;
    return g_mock_rc;
}

static int mock_xc_monitor_write_ctrlreg2(xc_interface *xch, uint32_t dom, uint16_t index,
        bool enable, bool sync, uint64_t bitmask, bool onchangeonly)
{
    (void)xch;
    (void)dom;
    (void)index;
    (void)enable;
    (void)sync;
    (void)bitmask;
    (void)onchangeonly;
    return g_mock_rc;
}

static int mock_xc_monitor_mov_to_msr2(xc_interface *xch, uint32_t dom, uint32_t msr, bool enable)
{
    (void)xch;
    (void)dom;
    (void)msr;
    (void)enable;
    return g_mock_rc;
}

static int mock_xc_monitor_singlestep(xc_interface *xch, uint32_t dom, bool enable)
{
    (void)xch;
    (void)dom;
    (void)enable;
    return g_mock_rc;
}

static vmi_instance_t make_mock_xen_vmi(xen_instance_t **out_xen, xen_events_t **out_xe)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->mode = VMI_XEN;

    xen_instance_t *xen = g_malloc0(sizeof(xen_instance_t));
    xen->xchandle = (xc_interface *)0x1; /* non-null fake handle */
    xen->domainid = 42;
    xen->major_version = 4;
    xen->minor_version = 17;
    xen->libxcw.xc_monitor_write_ctrlreg = mock_xc_monitor_write_ctrlreg;
    xen->libxcw.xc_monitor_mov_to_msr = mock_xc_monitor_mov_to_msr;
    xen->libxcw.xc_monitor_write_ctrlreg2 = mock_xc_monitor_write_ctrlreg2;
    xen->libxcw.xc_monitor_mov_to_msr2 = mock_xc_monitor_mov_to_msr2;
    xen->libxcw.xc_monitor_singlestep = mock_xc_monitor_singlestep;
    xen->libxcw.xc_set_mem_access = mock_xc_set_mem_access;
    xen->libxcw.xc_domain_debug_control = mock_xc_domain_debug_control;
    xen->libxcw.xc_altp2m_set_mem_access = mock_xc_altp2m_set_mem_access;
    xen->libxcw.xc_altp2m_set_mem_access_multi = mock_xc_altp2m_set_mem_access_multi;

    xen_events_t *xe = g_malloc0(sizeof(xen_events_t));
    xe->xce_handle = (xc_evtchn *)0x1;
    xe->monitor_capabilities = ~0U;
    xen->events = xe;

    g_free(vmi->driver.driver_data);
    vmi->driver.driver_data = xen;
    g_free(ram);

    *out_xen = xen;
    *out_xe = xe;
    return vmi;
}

static void free_mock_xen_vmi(vmi_instance_t vmi)
{
    xen_instance_t *xen = (xen_instance_t *)vmi->driver.driver_data;
    g_free(xen->events);
    g_free(xen);
    vmi->driver.driver_data = NULL;
    free_mock_vmi(vmi);
}


START_TEST(test_xen_set_reg_and_mem_access)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);
    g_mock_rc = 0;

    reg_event_t re;
    memset(&re, 0, sizeof(re));
    reg_t regs[] = { CR0, CR3, CR4, XCR0, MSR_ALL, MSR_ANY, MSR_STAR };
    for (size_t i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        re.reg = regs[i];
        re.in_access = VMI_REGACCESS_W;
        re.onchange = 1;
        (void)xen_set_reg_access(vmi, &re);
        re.in_access = VMI_REGACCESS_N;
        (void)xen_set_reg_access(vmi, &re);
    }

    /* Unsupported reg */
    re.reg = RAX;
    re.in_access = VMI_REGACCESS_W;
    ck_assert_int_eq(xen_set_reg_access(vmi, &re), VMI_FAILURE);

    /* Failing hypercall */
    g_mock_rc = -1;
    re.reg = CR3;
    re.in_access = VMI_REGACCESS_W;
    ck_assert_int_eq(xen_set_reg_access(vmi, &re), VMI_FAILURE);
    g_mock_rc = 0;

    /* mem_access_range across all access modes */
    vmi_mem_access_t modes[] = {
        VMI_MEMACCESS_N, VMI_MEMACCESS_R, VMI_MEMACCESS_W, VMI_MEMACCESS_X,
        VMI_MEMACCESS_RW, VMI_MEMACCESS_RX, VMI_MEMACCESS_WX, VMI_MEMACCESS_RWX,
        VMI_MEMACCESS_W2X, VMI_MEMACCESS_RWX2N
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        (void)xen_set_mem_access_range(vmi, 0x10, 0x14, modes[i], 0);
        (void)xen_set_mem_access_range(vmi, 0x10, 0x14, modes[i], 1);
    }
    /* Old Xen version rejects */
    xen->minor_version = 10;
    ck_assert_int_eq(xen_set_mem_access_range(vmi, 0x10, 0x14, VMI_MEMACCESS_RW, 0), VMI_FAILURE);
    xen->minor_version = 17;

    /* Invalid handle / domid safety checks */
    xen->domainid = (domid_t)VMI_INVALID_DOMID;
    ck_assert_int_eq(xen_set_mem_access_range(vmi, 0x10, 0x14, VMI_MEMACCESS_R, 0), VMI_FAILURE);
    ck_assert_int_eq(xen_set_reg_access(vmi, &re), VMI_FAILURE);
    xen->domainid = 42;

    /* Single step */
    single_step_event_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.enable = 1;
    SET_VCPU_SINGLESTEP(ss, 0);
    (void)xen_start_single_step(vmi, &ss);
    g_mock_rc = -1;
    ck_assert_int_eq(xen_start_single_step(vmi, &ss), VMI_FAILURE);
    g_mock_rc = 0;

    /* Exercise ctrlreg with filter bitmask (xc_monitor_write_ctrlreg2) & MSR_ALL fallback */
    xen->libxcw.xc_monitor_write_ctrlreg = NULL;
    xen->libxcw.xc_monitor_mov_to_msr = NULL;
    for (size_t i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        re.reg = regs[i];
        re.in_access = VMI_REGACCESS_W;
        re.msr = 0x174;
        (void)xen_set_reg_access(vmi, &re);
        re.in_access = VMI_REGACCESS_N;
        (void)xen_set_reg_access(vmi, &re);
    }
    /* Error path with monitor_write_ctrlreg2 & monitor_mov_to_msr2 */
    g_mock_rc = -1;
    re.reg = CR0;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    re.reg = CR3;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    re.reg = CR4;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    re.reg = XCR0;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    re.reg = MSR_ALL;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    re.reg = MSR_ANY;
    re.msr = 0x174;
    re.in_access = VMI_REGACCESS_W;
    (void)xen_set_reg_access(vmi, &re);
    g_mock_rc = 0;
    xen->libxcw.xc_monitor_write_ctrlreg = mock_xc_monitor_write_ctrlreg;
    xen->libxcw.xc_monitor_mov_to_msr = mock_xc_monitor_mov_to_msr;

    /* Single step enabled with capabilities */
    xe->monitor_singlestep_on = 0;
    ss.enable = 1;
    SET_VCPU_SINGLESTEP(ss, 0);
    SET_VCPU_SINGLESTEP(ss, 1);
    ck_assert_int_eq(xen_start_single_step(vmi, &ss), VMI_SUCCESS);
    /* Already enabled path */
    ck_assert_int_eq(xen_start_single_step(vmi, &ss), VMI_SUCCESS);
    /* Invalid vcpu bit / failure path */
    xe->monitor_singlestep_on = 0;
    g_mock_rc = -1;
    ck_assert_int_eq(xen_start_single_step(vmi, &ss), VMI_FAILURE);
    g_mock_rc = 0;
    /* Unsupported capabilities */
    xe->monitor_capabilities = 0;
    ck_assert_int_eq(xen_start_single_step(vmi, &ss), VMI_FAILURE);
    re.reg = CR3;
    re.in_access = VMI_REGACCESS_W;
    ck_assert_int_eq(xen_set_reg_access(vmi, &re), VMI_FAILURE);
    re.reg = MSR_ALL;
    re.in_access = VMI_REGACCESS_W;
    ck_assert_int_eq(xen_set_reg_access(vmi, &re), VMI_FAILURE);
    xe->monitor_capabilities = ~0U;

    free_mock_xen_vmi(vmi);
}
END_TEST

static void *g_fake_ring = NULL;
static void *mock_xc_monitor_enable(xc_interface *xch, uint32_t dom, uint32_t *port)
{
    (void)xch;
    (void)dom;
    if (port) *port = 7;
    return g_fake_ring;
}
static int mock_xc_monitor_disable(xc_interface *xch, uint32_t dom)
{
    (void)xch;
    (void)dom;
    return 0;
}
static int mock_xc_monitor_get_capabilities(xc_interface *xch, uint32_t dom, uint32_t *caps)
{
    (void)xch;
    (void)dom;
    if (caps) *caps = ~0U;
    return 0;
}
static int mock_xc_evtchn_fd(xc_evtchn *xce)
{
    (void)xce;
    return -1;
}
static xc_evtchn_port_or_error_t mock_xc_evtchn_bind_interdomain(xc_evtchn *xce, int dom, evtchn_port_t port)
{
    (void)xce;
    (void)dom;
    (void)port;
    return 9;
}
static int mock_xc_evtchn_unbind(xc_evtchn *xce, evtchn_port_t port)
{
    (void)xce;
    (void)port;
    return 0;
}
static int mock_xc_vm_event_get_version(xc_interface *xch)
{
    (void)xch;
    return 7;
}

static int mock_xc_domain_getinfolist(xc_interface *xch, uint32_t first_dom, unsigned int max_doms, xc_domaininfo_t *info)
{
    (void)xch;
    (void)max_doms;
    info[0].domain = first_dom;
    info[0].flags = XEN_DOMINF_paused;
    return 1;
}

static xc_evtchn *mock_xc_evtchn_open_fail(xentoollog_logger *logger, unsigned open_flags)
{
    (void)logger;
    (void)open_flags;
    return NULL;
}

static int mock_xc_evtchn_close(xc_evtchn *xce)
{
    (void)xce;
    return 0;
}

extern status_t xen_init_events(vmi_instance_t vmi, uint32_t init_flags, vmi_init_data_t *init_data);
extern void xen_events_destroy(vmi_instance_t vmi);
extern uint64_t xen_get_domainid_from_uuid(vmi_instance_t vmi, const char *uuid);
extern status_t xen_set_vcpureg(vmi_instance_t vmi, uint64_t value, reg_t reg, unsigned long vcpu);
extern status_t xen_set_vcpuregs(vmi_instance_t vmi, registers_t *regs, unsigned long vcpu);

static int mock_xc_monitor_swbp(xc_interface *xch, uint32_t domain_id, bool enable)
{
    (void)xch;
    (void)domain_id;
    (void)enable;
    return 0;
}

static int mock_xc_evtchn_notify(xc_evtchn *xce, evtchn_port_t port)
{
    (void)xce;
    (void)port;
    return 0;
}

static void *g_last_x86_regs = NULL, *g_last_emul_read = NULL, *g_last_emul_insn = NULL;
static event_response_t mock_xen_ev_cb(vmi_instance_t vmi, vmi_event_t *event)
{
    (void)vmi;
    event->slat_id = 1;
    if (event->type == VMI_EVENT_MEMORY) {
        g_last_x86_regs = g_malloc0(sizeof(x86_registers_t));
        g_last_emul_read = g_malloc0(sizeof(emul_read_t));
        g_last_emul_insn = g_malloc0(sizeof(emul_insn_t));
        event->x86_regs = g_last_x86_regs;
        event->emul_read = g_last_emul_read;
        event->emul_read->size = 4;
        event->emul_insn = g_last_emul_insn;
        event->emul_insn->data[0] = 0x90;
        return VMI_EVENT_RESPONSE_EMULATE |
               VMI_EVENT_RESPONSE_EMULATE_NOWRITE |
               VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP |
               VMI_EVENT_RESPONSE_VMM_PAGETABLE_ID |
               VMI_EVENT_RESPONSE_DENY |
               VMI_EVENT_RESPONSE_GET_NEXT_INTERRUPT |
               VMI_EVENT_RESPONSE_SET_REGISTERS |
               VMI_EVENT_RESPONSE_SET_EMUL_READ_DATA |
               VMI_EVENT_RESPONSE_SET_EMUL_INSN;
    }
    return VMI_EVENT_RESPONSE_NONE;
}

static void push_req7(vm_event_7_back_ring_t *br, uint32_t idx, uint32_t version, uint32_t reason)
{
    vm_event_7_request_t *req = RING_GET_REQUEST(br, idx);
    memset(req, 0, sizeof(*req));
    req->version = version;
    req->reason = reason;
    req->vcpu_id = 0;
    req->flags = VM_EVENT_FLAG_VCPU_PAUSED;
    if (reason == VM_EVENT_REASON_WRITE_CTRLREG) {
        req->u.write_ctrlreg.index = VM_EVENT_X86_CR3;
    } else if (reason == VM_EVENT_REASON_MOV_TO_MSR) {
        req->u.mov_to_msr.msr = 0x174;
    } else if (reason == VM_EVENT_REASON_MEM_ACCESS) {
        req->u.mem_access.gfn = 0x2;
        req->u.mem_access.flags = MEM_ACCESS_R | MEM_ACCESS_W;
    } else if (reason == VM_EVENT_REASON_SINGLESTEP) {
        req->u.singlestep.gfn = 0x2;
    } else if (reason == VM_EVENT_REASON_SOFTWARE_BREAKPOINT) {
        req->u.software_breakpoint.gfn = 0x2;
    } else if (reason == VM_EVENT_REASON_INTERRUPT) {
        req->u.interrupt.x86.vector = 3;
    } else if (reason == VM_EVENT_REASON_DEBUG_EXCEPTION) {
        req->u.debug_exception.gfn = 0x2;
    }
}

START_TEST(test_xen_process_requests_7_all_reasons)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);
    xen->libxcw.xc_evtchn_notify = mock_xc_evtchn_notify;
    xen->libxcw.xc_monitor_enable = mock_xc_monitor_enable;
    xen->libxcw.xc_monitor_disable = mock_xc_monitor_disable;
    xen->libxcw.xc_monitor_get_capabilities = mock_xc_monitor_get_capabilities;
    xen->libxcw.xc_evtchn_fd = mock_xc_evtchn_fd;
    xen->libxcw.xc_evtchn_bind_interdomain = mock_xc_evtchn_bind_interdomain;
    xen->libxcw.xc_evtchn_unbind = mock_xc_evtchn_unbind;
    xen->libxcw.xc_evtchn_close = mock_xc_evtchn_close;
    xen->libxcw.xc_domain_getinfolist = mock_xc_domain_getinfolist;
    xen->libxcw.xc_vm_event_get_version = mock_xc_vm_event_get_version;

    /* Allocate and init fake 4KB ring and initialize via xen_init_events */
    vm_event_7_sring_t *sring = g_malloc0(VMI_PS_4KB);
    g_fake_ring = sring;
    xen->libxcw.xc_evtchn_open = mock_xc_evtchn_open_fail;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_SUCCESS);
    SHARED_RING_INIT(sring);
    BACK_RING_INIT(&xe->back_ring_7, sring, VMI_PS_4KB);

    /* Register handlers for all event types so callbacks & process_response fire */
    vmi_event_t ev_reg, ev_msr, ev_mem, ev_ss, ev_int, ev_guest, ev_cpuid, ev_dbg, ev_priv, ev_desc, ev_io, ev_vmexit;
    memset(&ev_reg, 0, sizeof(ev_reg));
    ev_reg.type = VMI_EVENT_REGISTER;
    ev_reg.reg_event.reg = CR3;
    ev_reg.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->reg_events, GINT_TO_POINTER(CR3), &ev_reg);

    memset(&ev_msr, 0, sizeof(ev_msr));
    ev_msr.type = VMI_EVENT_REGISTER;
    ev_msr.reg_event.reg = MSR_ALL;
    ev_msr.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->reg_events, GINT_TO_POINTER(MSR_ALL), &ev_msr);

    memset(&ev_mem, 0, sizeof(ev_mem));
    ev_mem.type = VMI_EVENT_MEMORY;
    ev_mem.mem_event.gfn = 0x2;
    ev_mem.mem_event.in_access = VMI_MEMACCESS_RW;
    ev_mem.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->mem_events_on_gfn, GINT_TO_POINTER(0x2), &ev_mem);

    memset(&ev_ss, 0, sizeof(ev_ss));
    ev_ss.type = VMI_EVENT_SINGLESTEP;
    ev_ss.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->ss_events, GINT_TO_POINTER(0), &ev_ss);

    memset(&ev_int, 0, sizeof(ev_int));
    ev_int.type = VMI_EVENT_INTERRUPT;
    ev_int.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->interrupt_events, GINT_TO_POINTER(INT3), &ev_int);

    memset(&ev_guest, 0, sizeof(ev_guest));
    ev_guest.callback = mock_xen_ev_cb;
    vmi->guest_requested_event = &ev_guest;
    memset(&ev_cpuid, 0, sizeof(ev_cpuid));
    ev_cpuid.callback = mock_xen_ev_cb;
    vmi->cpuid_event = &ev_cpuid;
    memset(&ev_dbg, 0, sizeof(ev_dbg));
    ev_dbg.callback = mock_xen_ev_cb;
    vmi->debug_event = &ev_dbg;
    memset(&ev_priv, 0, sizeof(ev_priv));
    ev_priv.callback = mock_xen_ev_cb;
    vmi->privcall_event = &ev_priv;
    memset(&ev_desc, 0, sizeof(ev_desc));
    ev_desc.callback = mock_xen_ev_cb;
    vmi->descriptor_access_event = &ev_desc;
    memset(&ev_io, 0, sizeof(ev_io));
    ev_io.callback = mock_xen_ev_cb;
    vmi->io_event = &ev_io;
    memset(&ev_vmexit, 0, sizeof(ev_vmexit));
    ev_vmexit.callback = mock_xen_ev_cb;
    vmi->vmexit_event = &ev_vmexit;

    uint32_t reasons[] = {
        VM_EVENT_REASON_MEM_ACCESS,
        VM_EVENT_REASON_WRITE_CTRLREG,
        VM_EVENT_REASON_MOV_TO_MSR,
        VM_EVENT_REASON_SINGLESTEP,
        VM_EVENT_REASON_SOFTWARE_BREAKPOINT,
        VM_EVENT_REASON_GUEST_REQUEST,
        VM_EVENT_REASON_CPUID,
        VM_EVENT_REASON_DEBUG_EXCEPTION,
        VM_EVENT_REASON_PRIVILEGED_CALL,
        VM_EVENT_REASON_INTERRUPT,
        VM_EVENT_REASON_DESCRIPTOR_ACCESS,
        VM_EVENT_REASON_IO_INSTRUCTION,
        VM_EVENT_REASON_VMEXIT,
    };
    uint32_t n = sizeof(reasons) / sizeof(reasons[0]);
    uint32_t processed = 0;
    for (uint32_t i = 0; i < n; i++) {
        push_req7(&xe->back_ring_7, i, 7, reasons[i]);
        sring->req_prod = i + 1;
        processed = 0;
        (void)process_requests_7(vmi, &processed);
        (void)processed;
    }

    /* Version mismatch returns VMI_FAILURE */
    push_req7(&xe->back_ring_7, n, 6, VM_EVENT_REASON_MEM_ACCESS);
    sring->req_prod = n + 1;
    ck_assert_int_eq(process_requests_7(vmi, &processed), VMI_FAILURE);

    xe->ring_page = NULL;
    g_hash_table_remove_all(vmi->reg_events);
    g_hash_table_remove_all(vmi->mem_events_on_gfn);
    g_hash_table_remove_all(vmi->ss_events);
    g_hash_table_remove_all(vmi->interrupt_events);
    if (g_last_emul_read) { g_free(g_last_emul_read); g_last_emul_read = NULL; }
    if (g_last_x86_regs) { g_free(g_last_x86_regs); g_last_x86_regs = NULL; }
    vmi->guest_requested_event = NULL;
    vmi->cpuid_event = NULL;
    vmi->debug_event = NULL;
    vmi->privcall_event = NULL;
    vmi->descriptor_access_event = NULL;
    vmi->io_event = NULL;
    vmi->vmexit_event = NULL;
    xen_events_destroy(vmi);
    g_fake_ring = NULL;
    g_free(sring);
    xen->events = NULL;
    free_mock_xen_vmi(vmi);
}
END_TEST

static void *g_mon_en_ret = NULL;
static int g_mon_en_errno = 0;
static void *mock_xc_monitor_enable_err(xc_interface *xch, uint32_t dom, uint32_t *port)
{
    (void)xch;
    (void)dom;
    (void)port;
    errno = g_mon_en_errno;
    return g_mon_en_ret;
}

START_TEST(test_xen_init_events_and_destroy_paths)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);

    /* Safety checks */
    xen->domainid = (domid_t)VMI_INVALID_DOMID;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen_events_destroy(vmi);
    xen->domainid = 42;

    xen->xchandle = NULL;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen_events_destroy(vmi);
    xen->xchandle = (xc_interface *)0x1;

    xen->minor_version = 5;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen->minor_version = 17;

    /* xc_monitor_enable failures with EBUSY, ENODEV, EIO */
    xen->libxcw.xc_monitor_enable = mock_xc_monitor_enable_err;
    g_mon_en_ret = NULL;
    g_mon_en_errno = EBUSY;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen->events = g_malloc0(sizeof(xen_events_t));
    g_mon_en_errno = ENODEV;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen->events = g_malloc0(sizeof(xen_events_t));
    g_mon_en_errno = EIO;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, NULL), VMI_FAILURE);
    xen->events = g_malloc0(sizeof(xen_events_t));

    /* NULL xen_events_t destroy check */
    xen_events_t *saved_xe = xen->events;
    xen->events = NULL;
    xen_events_destroy(vmi);
    g_free(saved_xe);
    xen->events = g_malloc0(sizeof(xen_events_t));

    /* Generic mem event hit & miss via process_requests_7 */
    xen->libxcw.xc_monitor_enable = mock_xc_monitor_enable;
    xen->libxcw.xc_monitor_disable = mock_xc_monitor_disable;
    xen->libxcw.xc_monitor_get_capabilities = mock_xc_monitor_get_capabilities;
    xen->libxcw.xc_evtchn_fd = mock_xc_evtchn_fd;
    xen->libxcw.xc_evtchn_bind_interdomain = mock_xc_evtchn_bind_interdomain;
    xen->libxcw.xc_evtchn_unbind = mock_xc_evtchn_unbind;
    xen->libxcw.xc_evtchn_close = mock_xc_evtchn_close;
    xen->libxcw.xc_evtchn_notify = mock_xc_evtchn_notify;
    xen->libxcw.xc_vm_event_get_version = mock_xc_vm_event_get_version;
    xen->libxcw.xc_domain_getinfolist = mock_xc_domain_getinfolist;

    vm_event_7_sring_t *sring = g_malloc0(VMI_PS_4KB);
    g_fake_ring = sring;
    xen->events->xce_handle = (xc_evtchn *)0x1;
    vmi_init_data_t *idata = g_malloc0(sizeof(vmi_init_data_t) + sizeof(vmi_init_data_entry_t));
    idata->count = 1;
    idata->entry[0].type = VMI_INIT_DATA_XEN_EVTCHN;
    idata->entry[0].data = (void *)0x1;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, idata), VMI_SUCCESS);
    g_free(idata);

    SHARED_RING_INIT(sring);
    BACK_RING_INIT(&xen->events->back_ring_7, sring, VMI_PS_4KB);

    vmi_event_t ev_gen;
    memset(&ev_gen, 0, sizeof(ev_gen));
    ev_gen.type = VMI_EVENT_MEMORY;
    ev_gen.mem_event.generic = 1;
    ev_gen.mem_event.in_access = VMI_MEMACCESS_RWX;
    ev_gen.callback = mock_xen_ev_cb;
    g_hash_table_insert(vmi->mem_events_generic, GINT_TO_POINTER(VMI_MEMACCESS_R), &ev_gen);

    push_req7(&xen->events->back_ring_7, 0, 7, VM_EVENT_REASON_MEM_ACCESS);
    sring->req_prod = 1;
    uint32_t proc = 0;
    (void)process_requests_7(vmi, &proc);
    if (g_last_x86_regs) { g_free(g_last_x86_regs); g_last_x86_regs = NULL; }
    if (g_last_emul_read) { g_free(g_last_emul_read); g_last_emul_read = NULL; }
    g_hash_table_remove_all(vmi->mem_events_generic);

    /* Unmatched mem event */
    push_req7(&xen->events->back_ring_7, 1, 7, VM_EVENT_REASON_MEM_ACCESS);
    sring->req_prod = 2;
    (void)process_requests_7(vmi, &proc);

    g_free(xen->events);
    /* xc_evtchn_open == NULL failure */
    xen->events = g_malloc0(sizeof(xen_events_t));
    xen->libxcw.xc_evtchn_open = mock_xc_evtchn_open_fail;
    g_mon_en_ret = sring;
    xen->libxcw.xc_monitor_enable = mock_xc_monitor_enable;
    (void)xen_init_events(vmi, VMI_INIT_EVENTS, NULL);
    xen->events = NULL;

    /* Unsupported vm_event version (99) */
    xen->events = g_malloc0(sizeof(xen_events_t));
    xen->events->xce_handle = (xc_evtchn *)0x1;
    static int (*saved_ver)(xc_interface *);
    saved_ver = xen->libxcw.xc_vm_event_get_version;
    xen->libxcw.xc_vm_event_get_version = NULL;
    xen->minor_version = 6;
    (void)xen_init_events(vmi, VMI_INIT_EVENTS, NULL);
    xen->minor_version = 10;
    (void)xen_init_events(vmi, VMI_INIT_EVENTS, NULL);
    xen->minor_version = 11;
    (void)xen_init_events(vmi, VMI_INIT_EVENTS, NULL);
    xen->minor_version = 12;
    (void)xen_init_events(vmi, VMI_INIT_EVENTS, NULL);
    xen->minor_version = 17;
    xen->libxcw.xc_vm_event_get_version = saved_ver;
    g_free(xen->events);
    xen->events = NULL;

    /* Restore valid event handle and clean up */
    g_free(xen->events);
    xen->events = g_malloc0(sizeof(xen_events_t));
    xen->events->xce_handle = (xc_evtchn *)0x1;
    g_fake_ring = sring;
    idata = g_malloc0(sizeof(vmi_init_data_t) + sizeof(vmi_init_data_entry_t));
    idata->count = 1;
    idata->entry[0].type = VMI_INIT_DATA_XEN_EVTCHN;
    idata->entry[0].data = (void *)0x1;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_EVENTS, idata), VMI_SUCCESS);
    g_free(idata);

    /* Exercise monitor_*_on teardown branches in xen_events_destroy */
    xen->events->monitor_cr0_on = 1;
    xen->events->monitor_cr3_on = 1;
    xen->events->monitor_cr4_on = 1;
    xen->events->monitor_xcr0_on = 1;
    xen->events->monitor_msr_on = 1;
    xen->events->monitor_singlestep_on = 1;
    xen->libxcw.xc_monitor_software_breakpoint = mock_xc_monitor_swbp;
    xen->events->monitor_intr_on = 1;
    xen->events->monitor_capabilities = ~0U;
    xen->events->ring_page = NULL;
    xen_events_destroy(vmi);
    g_fake_ring = NULL;
    g_free(sring);
    xen->events = NULL;
    free_mock_xen_vmi(vmi);
}
END_TEST

static int g_uuid_doms = 0;
static struct xs_handle *mock_xs_open(unsigned long flags)
{
    (void)flags;
    return g_uuid_doms >= 0 ? (struct xs_handle *)0x1 : NULL;
}
static void mock_xs_close(struct xs_handle *h)
{
    (void)h;
}
static char **mock_xs_directory(struct xs_handle *h, xs_transaction_t t, const char *path, unsigned int *num)
{
    (void)h;
    (void)t;
    (void)path;
    if (g_uuid_doms <= 0) {
        *num = 0;
        return NULL;
    }
    char **arr = malloc(sizeof(char *) + 4);
    arr[0] = (char *)(arr + 1);
    memcpy(arr[0], "77", 3);
    *num = 1;
    return arr;
}
static void *mock_xs_read(struct xs_handle *h, xs_transaction_t t, const char *path, unsigned int *len)
{
    (void)h;
    (void)t;
    (void)path;
    char *s = strdup("/vm/11000000-0000-0000-0000-0000000000ff");
    if (len) *len = (unsigned int)strlen(s);
    return s;
}

START_TEST(test_xen_get_domainid_from_uuid)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);
    xen->libxsw.xs_open = mock_xs_open;
    xen->libxsw.xs_close = mock_xs_close;
    xen->libxsw.xs_directory = mock_xs_directory;
    xen->libxsw.xs_read = mock_xs_read;

    /* NULL uuid */
    ck_assert_uint_eq(xen_get_domainid_from_uuid(vmi, NULL), VMI_INVALID_DOMID);

    /* xs_open fails */
    g_uuid_doms = -1;
    ck_assert_uint_eq(xen_get_domainid_from_uuid(vmi, "11000000-0000-0000-0000-0000000000ff"), VMI_INVALID_DOMID);

    /* Match & miss */
    g_uuid_doms = 1;
    (void)xen_get_domainid_from_uuid(vmi, "11000000-0000-0000-0000-0000000000ff");
    ck_assert_uint_eq(xen_get_domainid_from_uuid(vmi, "22000000-0000-0000-0000-0000000000ff"), VMI_INVALID_DOMID);

    /* Empty domain list */
    g_uuid_doms = 0;
    ck_assert_uint_eq(xen_get_domainid_from_uuid(vmi, "11000000-0000-0000-0000-0000000000ff"), VMI_INVALID_DOMID);

    free_mock_xen_vmi(vmi);
}
END_TEST

static int mock_xc_domain_pause_unpause(xc_interface *xch, uint32_t dom)
{
    (void)xch;
    (void)dom;
    return 0;
}

enum { MOCK_HVM_BUF_SIZE = sizeof(struct hvm_save_descriptor) * 2 + sizeof(HVM_SAVE_TYPE(CPU)) };
static int g_hvm_getctx_rc = 0;
static int mock_xc_hvm_getcontext(xc_interface *xch, uint32_t dom, uint8_t *buf, uint32_t size)
{
    (void)xch;
    (void)dom;
    (void)size;
    if (g_hvm_getctx_rc < 0)
        return g_hvm_getctx_rc;
    if (!buf)
        return (int)MOCK_HVM_BUF_SIZE;
    memset(buf, 0, MOCK_HVM_BUF_SIZE);
    struct hvm_save_descriptor *d = (struct hvm_save_descriptor *)buf;
    d->typecode = HVM_SAVE_CODE(CPU);
    d->instance = 0;
    d->length = sizeof(HVM_SAVE_TYPE(CPU));
    struct hvm_save_descriptor *end = (struct hvm_save_descriptor *)(buf + sizeof(*d) + sizeof(HVM_SAVE_TYPE(CPU)));
    end->typecode = HVM_SAVE_CODE(END);
    end->length = 0;
    return (int)MOCK_HVM_BUF_SIZE;
}

static int mock_xc_hvm_setcontext(xc_interface *xch, uint32_t dom, uint8_t *buf, uint32_t size)
{
    (void)xch;
    (void)dom;
    (void)buf;
    (void)size;
    return 0;
}

START_TEST(test_xen_hvm_set_vcpuregs)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);
    vmi->vm_type = HVM;
    xen->libxcw.xc_domain_pause = mock_xc_domain_pause_unpause;
    xen->libxcw.xc_domain_unpause = mock_xc_domain_pause_unpause;
    xen->libxcw.xc_domain_hvm_getcontext = mock_xc_hvm_getcontext;
    xen->libxcw.xc_domain_hvm_setcontext = mock_xc_hvm_setcontext;

    reg_t all_regs[] = {
        RAX, RBX, RCX, RDX, RBP, RSI, RDI, RSP,
        R8, R9, R10, R11, R12, R13, R14, R15,
        RIP, RFLAGS, CR0, CR2, CR3, CR4,
        DR0, DR1, DR2, DR3, DR6, DR7,
        CS_SEL, DS_SEL, ES_SEL, FS_SEL, GS_SEL, SS_SEL, TR_SEL, LDTR_SEL,
        CS_LIMIT, DS_LIMIT, ES_LIMIT, FS_LIMIT, GS_LIMIT, SS_LIMIT, TR_LIMIT, LDTR_LIMIT,
        IDTR_LIMIT, GDTR_LIMIT,
        CS_BASE, DS_BASE, ES_BASE, FS_BASE, GS_BASE, SS_BASE, TR_BASE, LDTR_BASE,
        IDTR_BASE, GDTR_BASE,
        CS_ARBYTES, DS_ARBYTES, ES_ARBYTES, FS_ARBYTES, GS_ARBYTES, SS_ARBYTES, TR_ARBYTES, LDTR_ARBYTES,
        SYSENTER_CS, SYSENTER_ESP, SYSENTER_EIP,
        MSR_EFER, MSR_STAR, MSR_LSTAR, MSR_CSTAR, MSR_SYSCALL_MASK,
        FS_BASE, GS_BASE, SHADOW_GS, TSC
    };
    for (size_t i = 0; i < sizeof(all_regs) / sizeof(all_regs[0]); i++) {
        (void)xen_set_vcpureg(vmi, 0x1234, all_regs[i], 0);
    }
    /* Invalid reg */
    ck_assert_int_eq(xen_set_vcpureg(vmi, 0x1234, MSR_ANY, 0), VMI_FAILURE);

    /* Bulk register set */
    registers_t regs;
    memset(&regs, 0, sizeof(regs));
    regs.x86.rax = 0x1111;
    regs.x86.rip = 0xdeadbeefULL;
    ck_assert_int_eq(xen_set_vcpuregs(vmi, &regs, 0), VMI_SUCCESS);
    g_hvm_getctx_rc = -1;
    ck_assert_int_eq(xen_set_vcpuregs(vmi, &regs, 0), VMI_FAILURE);
    g_hvm_getctx_rc = 0;

    free_mock_xen_vmi(vmi);
}
END_TEST


extern status_t xen_events_listen(vmi_instance_t vmi, uint32_t timeout);
extern status_t create_libxc_wrapper(xen_instance_t *xen);

static int g_watch_phase = 0;
static int g_watch_cb_count = 0;
static int g_watch_last_created = -1;

static event_response_t mock_watch_cb(vmi_instance_t vmi, vmi_event_t *event)
{
    (void)vmi;
    g_watch_cb_count++;
    g_watch_last_created = event->watch_event.created ? 1 : 0;
    return VMI_EVENT_RESPONSE_NONE;
}


static bool mock_xs_watch(struct xs_handle *h, const char *path, const char *token)
{
    (void)h;
    (void)path;
    (void)token;
    return true;
}

static bool mock_xs_unwatch(struct xs_handle *h, const char *path, const char *token)
{
    (void)h;
    (void)path;
    (void)token;
    return true;
}

static int g_pending_port = 7;
static evtchn_port_or_error_t mock_xc_evtchn_pending(xc_evtchn *xce)
{
    (void)xce;
    return g_pending_port;
}

static int mock_xs_fileno(struct xs_handle *h)
{
    (void)h;
    return 99;
}

static char **mock_xs_read_watch(struct xs_handle *h, unsigned int *num)
{
    (void)h;
    const char *p = (g_watch_phase == 0) ? "@introduceDomain" : "@releaseDomain";
    const char *t = (g_watch_phase == 0) ? "introduce" : "release";
    size_t lp = strlen(p) + 1;
    size_t lt = strlen(t) + 1;
    char *mem = calloc(1, sizeof(char *) * 2 + lp + lt);
    char **vec = (char **)mem;
    char *s0 = mem + sizeof(char *) * 2;
    char *s1 = s0 + lp;
    memcpy(s0, p, lp);
    memcpy(s1, t, lt);
    vec[XS_WATCH_PATH] = s0;
    vec[XS_WATCH_TOKEN] = s1;
    if (num)
        *num = 2;
    return vec;
}

static bool mock_xs_is_domain_introduced(struct xs_handle *h, unsigned int domid)
{
    (void)h;
    return (domid == 42);
}

static void *mock_xs_read_watch_vm(struct xs_handle *h, xs_transaction_t t, const char *path, unsigned int *len)
{
    (void)h;
    (void)t;
    if (path && strstr(path, "/local/domain/42/vm")) {
        char *res = strdup("/vm/11111111-2222-3333-4444-555555555555");
        if (len)
            *len = (unsigned int)strlen(res);
        return res;
    }
    return NULL;
}

static int g_watch_dom_alive = 1;
static int mock_xc_getinfolist_watch(xc_interface *xch, uint32_t first_domid, unsigned int max_doms, xc_domaininfo_t *info)
{
    (void)xch;
    (void)max_doms;
    if (g_watch_dom_alive && first_domid <= 42) {
        memset(info, 0, sizeof(*info));
        info->domain = 42;
        return 1;
    }
    return 0;
}

static status_t mock_process_requests_noop(vmi_instance_t vmi, uint32_t *processed)
{
    (void)vmi;
    if (processed)
        *processed = 0;
    return VMI_SUCCESS;
}

static status_t mock_process_requests_fail(vmi_instance_t vmi, uint32_t *processed)
{
    (void)vmi;
    (void)processed;
    return VMI_FAILURE;
}

static gboolean cmp_domid_key(gconstpointer a, gconstpointer b, gpointer user_data)
{
    (void)user_data;
    uint32_t da = *(const uint32_t *)a;
    uint32_t db = *(const uint32_t *)b;
    return (da < db) ? -1 : ((da > db) ? 1 : 0);
}

START_TEST(test_xen_events_listen_and_domain_watch)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);

    /* Safety checks: NULL xen / NULL xe */
    xen->events = NULL;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_FAILURE);
    xen->events = xe;

    /* Set up xen_init_events to populate process_xs_event[XS_EVENT_REASON_DOMAIN_WATCH] */
    xen->major_version = 4;
    xen->minor_version = 16;
    xen->xshandle = (struct xs_handle *)0x2;
    xen->domains = g_tree_new_full((GCompareDataFunc)cmp_domid_key, NULL, free, free);
    xen->libxsw.xs_watch = mock_xs_watch;
    xen->libxsw.xs_unwatch = mock_xs_unwatch;
    xen->libxsw.xs_fileno = mock_xs_fileno;
    xen->libxsw.xs_read_watch = mock_xs_read_watch;
    xen->libxcw.xc_monitor_enable = mock_xc_monitor_enable;
    xen->libxcw.xc_monitor_disable = mock_xc_monitor_disable;
    xen->libxcw.xc_monitor_get_capabilities = mock_xc_monitor_get_capabilities;
    xen->libxcw.xc_vm_event_get_version = mock_xc_vm_event_get_version;
    xen->libxcw.xc_evtchn_notify = mock_xc_evtchn_notify;
    xen->libxcw.xc_evtchn_fd = mock_xc_evtchn_fd;
    xen->libxcw.xc_evtchn_bind_interdomain = mock_xc_evtchn_bind_interdomain;
    xen->libxcw.xc_evtchn_unbind = mock_xc_evtchn_unbind;
    xen->libxcw.xc_evtchn_close = mock_xc_evtchn_close;
    xen->libxsw.xs_is_domain_introduced = mock_xs_is_domain_introduced;
    xen->libxsw.xs_read = mock_xs_read_watch_vm;
    xen->libxcw.xc_domain_pause = mock_xc_domain_pause_unpause;
    xen->libxcw.xc_domain_unpause = mock_xc_domain_pause_unpause;
    xen->libxcw.xc_domain_getinfolist = mock_xc_getinfolist_watch;
    xen->libxcw.xc_evtchn_unmask = mock_xc_evtchn_notify;
    xen->libxcw.xc_evtchn_pending = mock_xc_evtchn_pending;

    static uint8_t watch_sring[4096];
    memset(watch_sring, 0, sizeof(watch_sring));
    vm_event_7_sring_t *sring = (vm_event_7_sring_t *)watch_sring;
    SHARED_RING_INIT(sring);
    g_fake_ring = sring;
    xen->minor_version = 17;
    xen->events->xce_handle = (xc_evtchn *)0x1;

    vmi_init_data_t *idata = g_malloc0(sizeof(vmi_init_data_t) + sizeof(vmi_init_data_entry_t));
    idata->count = 1;
    idata->entry[0].type = VMI_INIT_DATA_XEN_EVTCHN;
    idata->entry[0].data = (void *)0x1;
    ck_assert_int_eq(xen_init_events(vmi, VMI_INIT_DOMAINWATCH | VMI_INIT_EVENTS, idata), VMI_SUCCESS);
    g_free(idata);

    vmi_event_t watch_ev;
    memset(&watch_ev, 0, sizeof(watch_ev));
    watch_ev.version = VMI_EVENTS_VERSION;
    watch_ev.type = VMI_EVENT_DOMAIN_WATCH;
    watch_ev.callback = mock_watch_cb;
    vmi->watch_domain_event = &watch_ev;

    /* 1. "introduce" via xen_events_listen (external_poll = 1) */
    g_watch_phase = 0;
    g_watch_dom_alive = 1;
    g_watch_cb_count = 0;
    g_watch_last_created = -1;
    xen->events->external_poll = 1;
    xen->events->fd[1].revents = POLLIN;
    vmi->init_flags = VMI_INIT_DOMAINWATCH;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_SUCCESS);
    ck_assert_int_eq(g_watch_cb_count, 1);
    ck_assert_int_eq(g_watch_last_created, 1);

    /* 2. "release" via xen_events_listen */
    g_watch_phase = 1;
    g_watch_dom_alive = 0;
    (void)xen_events_listen(vmi, 0);

    /* 3. VMI_INIT_EVENTS path with noop + fail + pending clear_events */
    vmi->init_flags = VMI_INIT_EVENTS;
    xen->events->fd[1].revents = 0;
    xen->events->process_requests = mock_process_requests_noop;
    g_pending_port = xen->events->port;
    ck_assert_int_eq(xen_events_listen(vmi, 1), VMI_SUCCESS);

    xen->events->process_requests = mock_process_requests_fail;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_FAILURE);

    /* 4. With clear_events table (empty) and swap_events = NULL, plus shutting_down = 1 */
    xen->events->process_requests = mock_process_requests_noop;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_SUCCESS);
    vmi->shutting_down = 1;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_SUCCESS);
    vmi->shutting_down = 0;

    /* 5. Exercise swap/clear/unmask-fail/NULL-xen branches in xen_events_listen */
    vmi_event_t ev_clear;
    memset(&ev_clear, 0, sizeof(ev_clear));
    ev_clear.type = VMI_EVENT_INTERRUPT;
    ev_clear.version = VMI_EVENTS_VERSION;
    g_hash_table_insert(vmi->clear_events, &ev_clear, NULL);
    vmi->event_callback = 1;
    xen->events->process_requests = mock_process_requests_noop;
    g_pending_port = -1;
    ck_assert_int_eq(xen_events_listen(vmi, 1), VMI_FAILURE);
    g_pending_port = xen->events->port;
    vmi->swap_events = NULL;
    g_hash_table_insert(vmi->clear_events, &ev_clear, NULL);
    xen->events->process_requests = mock_process_requests_fail;
    (void)xen_events_listen(vmi, 0);
    g_hash_table_remove_all(vmi->clear_events);
    vmi->event_callback = 0;
    g_pending_port = xen->events->port;

    xen_instance_t *saved_xen = (xen_instance_t *)vmi->driver.driver_data;
    vmi->driver.driver_data = NULL;
    ck_assert_int_eq(xen_events_listen(vmi, 0), VMI_FAILURE);
    vmi->driver.driver_data = saved_xen;

    xen->events->ring_page = NULL;
    g_fake_ring = NULL;
    g_tree_destroy(xen->domains);
    xen->domains = NULL;
    vmi->watch_domain_event = NULL;
    free_mock_xen_vmi(vmi);
}
END_TEST

START_TEST(test_xen_libxc_sanity_check)
{
    xen_instance_t xen;
    memset(&xen, 0, sizeof(xen));
    /* create_libxc_wrapper loads libxenctrl.so and runs sanity_check() */
    status_t rc = create_libxc_wrapper(&xen);
    (void)rc;
    if (xen.libxcw.handle)
        dlclose(xen.libxcw.handle);
}
END_TEST


extern status_t xen_read_disk(vmi_instance_t vmi, const char *device_id, uint64_t offset, uint64_t count, void *buffer);

static const char *g_disk_raw_path = NULL;
static const char *g_disk_be_type = "phy";
static const char *g_disk_dev_type = "disk";
static const char *g_disk_state = "4";

static void *mock_xs_read_disk(struct xs_handle *h, xs_transaction_t t, const char *path, unsigned int *len)
{
    (void)h;
    (void)t;
    const char *val = NULL;
    if (!path)
        return NULL;
    if (strstr(path, "/state"))
        val = g_disk_state;
    else if (strstr(path, "/device-type"))
        val = g_disk_dev_type;
    else if (strstr(path, "/backend"))
        val = "/mock/be";
    else if (strstr(path, "/mock/be/type"))
        val = g_disk_be_type;
    else if (strstr(path, "/mock/be/params"))
        val = g_disk_raw_path;
    if (!val)
        return NULL;
    if (len)
        *len = (unsigned int)strlen(val);
    return strdup(val);
}

START_TEST(test_xen_read_disk_paths)
{
    xen_instance_t *xen = NULL;
    xen_events_t *xe = NULL;
    vmi_instance_t vmi = make_mock_xen_vmi(&xen, &xe);
    xen->xshandle = (struct xs_handle *)0x2;
    xen->libxsw.xs_read = mock_xs_read_disk;

    uint8_t out[32];
    memset(out, 0, sizeof(out));

    /* Safety checks */
    ck_assert_int_eq(xen_read_disk(vmi, NULL, 0, 16, out), VMI_FAILURE);
    ck_assert_int_eq(xen_read_disk(vmi, "768", 0, 0, out), VMI_FAILURE);
    ck_assert_int_eq(xen_read_disk(vmi, "768", 0, 16, NULL), VMI_FAILURE);

    /* Inactive VBD */
    g_disk_state = "1";
    ck_assert_int_eq(xen_read_disk(vmi, "768", 0, 16, out), VMI_FAILURE);

    /* Active raw phy disk */
    g_disk_state = "4";
    g_disk_dev_type = "disk";
    g_disk_be_type = "phy";
    char *raw = write_temp_fixture(".raw", "0123456789abcdef0123456789abcdef", 32);
    g_disk_raw_path = raw;
    ck_assert_int_eq(xen_read_disk(vmi, "768", 0, 16, out), VMI_SUCCESS);
    ck_assert_int_eq(memcmp(out, "0123456789abcdef", 16), 0);

    /* CDROM / unimplemented backend type */
    g_disk_dev_type = "cdrom";
    ck_assert_int_eq(xen_read_disk(vmi, "768", 0, 16, out), VMI_FAILURE);

    /* qdisk qcow2 fail path */
    g_disk_dev_type = "disk";
    g_disk_be_type = "qdisk";
    (void)xen_read_disk(vmi, "768", 0, 16, out);

    unlink(raw);
    g_free(raw);
    free_mock_xen_vmi(vmi);
}
END_TEST

TCase *xen_events_unit_tcase(void)
{
    TCase *tc = tcase_create("LibVMI Xen Events Unit");
    tcase_add_test(tc, test_xen_set_reg_and_mem_access);
    tcase_add_test(tc, test_xen_process_requests_7_all_reasons);
    tcase_add_test(tc, test_xen_init_events_and_destroy_paths);
    tcase_add_test(tc, test_xen_get_domainid_from_uuid);
    tcase_add_test(tc, test_xen_hvm_set_vcpuregs);
    tcase_add_test(tc, test_xen_events_listen_and_domain_watch);
    tcase_add_test(tc, test_xen_libxc_sanity_check);
    tcase_add_test(tc, test_xen_read_disk_paths);
    return tc;
}
#else
TCase *xen_events_unit_tcase(void)
{
    return tcase_create("LibVMI Xen Events Unit (disabled)");
}
#endif
