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
#include <unistd.h>
#include <json-c/json.h>
#include <libvmi/libvmi.h>
#include <libvmi/json_profiles/rekall.h>
#include <libvmi/json_profiles/volatility_ist.h>
#include "check_tests.h"
#include "test_helpers.h"

static const char *MINIMAL_IST =
    "{"
    "  \"metadata\": { \"os\": \"linux\", \"producer\": { \"name\": \"dwarf2json\" } },"
    "  \"base_types\": {"
    "    \"unsigned int\": { \"size\": 4, \"signed\": false, \"kind\": \"int\" }"
    "  },"
    "  \"symbols\": {"
    "    \"init_task\": { \"address\": 16777216, \"constant_data\": \"\" },"
    "    \"_text\": { \"address\": 4096 }"
    "  },"
    "  \"user_types\": {"
    "    \"task_struct\": {"
    "      \"size\": 256,"
    "      \"kind\": \"struct\","
    "      \"fields\": {"
    "        \"pid\": { \"offset\": 64, \"type\": { \"kind\": \"base\", \"name\": \"unsigned int\" } },"
    "        \"tasks\": { \"offset\": 32, \"type\": { \"kind\": \"struct\", \"name\": \"list_head\" } },"
    "        \"flags\": { \"offset\": 16, \"type\": { \"kind\": \"bitfield\", \"bit_position\": 2, \"bit_length\": 5, \"type\": { \"kind\": \"base\", \"name\": \"unsigned int\" } } },"
    "        \"anon\": { \"offset\": 80, \"type\": { \"kind\": \"struct\", \"name\": \"unnamed_sub\" } },"
    "        \"ptr_field\": { \"offset\": 96, \"type\": { \"kind\": \"pointer\", \"subtype\": { \"kind\": \"base\", \"name\": \"unsigned int\" } } }"
    "      }"
    "    },"
    "    \"unnamed_sub\": {"
    "      \"size\": 16,"
    "      \"kind\": \"struct\","
    "      \"fields\": {"
    "        \"inner\": { \"offset\": 4, \"type\": { \"kind\": \"base\", \"name\": \"unsigned int\" } }"
    "      }"
    "    }"
    "  }"
    "}";

static const char *MINIMAL_REKALL =
    "{"
    "  \"$METADATA\": { \"ProfileClass\": \"Linux\", \"Type\": \"Profile\" },"
    "  \"$CONSTANTS\": { \"init_task\": 16777216, \"_text\": 4096 },"
    "  \"$STRUCTS\": {"
    "    \"task_struct\": [256, {"
    "      \"pid\": [64, [\"int\"]],"
    "      \"flags\": [16, [\"BitField\", { \"start_bit\": 2, \"end_bit\": 7, \"target\": \"unsigned int\" }]],"
    "      \"anon\": [80, [\"unnamed_sub\"]],"
    "      \"bad_bf\": [20, [\"BitField\", { \"start_bit\": 1 }]]"
    "    }],"
    "    \"unnamed_sub\": [16, {"
    "      \"inner\": [4, [\"int\"]]"
    "    }],"
    "    \"bad_struct\": \"not_an_array\""
    "  }"
    "}";

START_TEST(test_rekall_profile_parsing)
{
    char *path = write_temp_fixture(".json", MINIMAL_REKALL, strlen(MINIMAL_REKALL));
    ck_assert_ptr_nonnull(path);

    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);
    ck_assert(json_profile_init(vmi, path));

    addr_t rva = 0;
    size_t sz = 0, sb = 0, eb = 0;

    /* Constants */
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "init_task", NULL, &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 16777216);
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "no_such", NULL, &rva, NULL), VMI_FAILURE);

    /* Struct size */
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "task_struct", NULL, &rva, &sz), VMI_SUCCESS);
    ck_assert_uint_eq(sz, 256);

    /* Struct field offset */
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "task_struct", "pid", &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 64);

    /* Recursive anonymous struct field lookup */
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "task_struct", "inner", &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 84);

    /* Missing field / bad struct */
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "task_struct", "missing", &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "no_struct", "pid", &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_symbol_to_rva(vmi->json.root, "bad_struct", "pid", &rva, NULL), VMI_FAILURE);

    /* Bitfield offset and size */
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "flags", &rva, &sb, &eb), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 16);
    ck_assert_uint_eq(sb, 2);
    ck_assert_uint_eq(eb, 7);

    /* Bitfield error paths */
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "pid", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "missing", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "bad_bf", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "no_struct", "flags", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(vmi->json.root, "bad_struct", "flags", &rva, &sb, &eb), VMI_FAILURE);

    /* Empty JSON object error paths */
    const char *type_name = NULL;
    /* Malformed anonymous structs in user_types */
    const char *bad_ist = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{}}}}}";
    json_object *bj = json_tokener_parse(bad_ist);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist2 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\",\"name\":\"missing_sub\"}}}}}}";
    bj = json_tokener_parse(bad_ist2);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist3 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\",\"name\":\"nofields\"}}}},\"nofields\":{}}}";
    bj = json_tokener_parse(bad_ist3);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist4 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\"}}}}}}";
    bj = json_tokener_parse(bad_ist4);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist5 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{}}}}}}";
    bj = json_tokener_parse(bad_ist5);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    json_object *empty = json_object_new_object();
    ck_assert_int_eq(rekall_profile_symbol_to_rva(empty, "init_task", NULL, &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_symbol_to_rva(empty, "task_struct", "pid", &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(rekall_profile_bitfield_offset_and_size(empty, "task_struct", "flags", &rva, &sb, &eb), VMI_FAILURE);
    json_object_put(empty);

    json_profile_destroy(vmi);
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(path);
    g_free(path);
}
END_TEST

START_TEST(test_volatility_ist_parsing)
{
    char *path = write_temp_fixture(".json", MINIMAL_IST, strlen(MINIMAL_IST));
    ck_assert_ptr_nonnull(path);

    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);
    ck_assert(json_profile_init(vmi, path));

    addr_t rva = 0;
    size_t sz = 0, sb = 0, eb = 0;
    const char *type_name = NULL;

    /* Symbol lookup */
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "init_task", NULL, &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 16777216);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "missing_sym", NULL, &rva, NULL), VMI_FAILURE);

    /* Struct size & field offset */
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "task_struct", NULL, &rva, &sz), VMI_SUCCESS);
    ck_assert_uint_eq(sz, 256);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "task_struct", "pid", &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 64);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "task_struct", "inner", &rva, NULL), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 84);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "task_struct", "missing", &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(vmi->json.root, "no_struct", "pid", &rva, NULL), VMI_FAILURE);

    /* Bitfield offset and size */
    ck_assert_int_eq(volatility_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "flags", &rva, &sb, &eb), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 16);
    ck_assert_uint_eq(sb, 2);
    ck_assert_uint_eq(eb, 7);
    ck_assert_int_eq(volatility_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "pid", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(volatility_profile_bitfield_offset_and_size(vmi->json.root, "task_struct", "missing", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(volatility_profile_bitfield_offset_and_size(vmi->json.root, "no_struct", "flags", &rva, &sb, &eb), VMI_FAILURE);

    /* Field type name */
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "task_struct", "pid", &type_name), VMI_SUCCESS);
    ck_assert_str_eq(type_name, "unsigned int");
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "task_struct", "tasks", &type_name), VMI_SUCCESS);
    ck_assert_str_eq(type_name, "list_head");
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "task_struct", "ptr_field", &type_name), VMI_FAILURE);
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "task_struct", "flags", &type_name), VMI_FAILURE);
    (void)volatility_struct_field_type_name(vmi->json.root, "task_struct", "inner", &type_name);
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "task_struct", "missing", &type_name), VMI_FAILURE);
    ck_assert_int_eq(volatility_struct_field_type_name(vmi->json.root, "no_struct", "pid", &type_name), VMI_FAILURE);

    /* Empty JSON object error paths */
    /* Malformed anonymous structs in user_types */
    const char *bad_ist = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{}}}}}";
    json_object *bj = json_tokener_parse(bad_ist);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist2 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\",\"name\":\"missing_sub\"}}}}}}";
    bj = json_tokener_parse(bad_ist2);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist3 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\",\"name\":\"nofields\"}}}},\"nofields\":{}}}";
    bj = json_tokener_parse(bad_ist3);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist4 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{\"kind\":\"struct\"}}}}}}";
    bj = json_tokener_parse(bad_ist4);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    const char *bad_ist5 = "{\"user_types\":{\"s\":{\"fields\":{\"unnamed_x\":{\"type\":{}}}}}}";
    bj = json_tokener_parse(bad_ist5);
    ck_assert_int_eq(volatility_struct_field_type_name(bj, "s", "z", &type_name), VMI_FAILURE);
    json_object_put(bj);
    json_object *empty = json_object_new_object();
    ck_assert_int_eq(volatility_ist_symbol_to_rva(empty, "init_task", NULL, &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(volatility_ist_symbol_to_rva(empty, "task_struct", "pid", &rva, NULL), VMI_FAILURE);
    ck_assert_int_eq(volatility_profile_bitfield_offset_and_size(empty, "task_struct", "flags", &rva, &sb, &eb), VMI_FAILURE);
    ck_assert_int_eq(volatility_struct_field_type_name(empty, "task_struct", "pid", &type_name), VMI_FAILURE);
    json_object_put(empty);

    json_profile_destroy(vmi);
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(path);
    g_free(path);
}
END_TEST

TCase *json_profiles_tcase(void)
{
    TCase *tc = tcase_create("LibVMI JSON Profiles");
    tcase_add_test(tc, test_rekall_profile_parsing);
    tcase_add_test(tc, test_volatility_ist_parsing);
    return tc;
}
