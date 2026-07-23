// get_group_members.cpp - Liệt kê các thành viên của group trong Active Directory
// Phiên bản cải tiến: Tự động phát hiện Primary Groups bằng cách kiểm tra RID và primaryGroupID
#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sddl.h>

#include "ldap_common.h"
#include "acl_common.h"

// ----------------------------------------------------------------------------
// Các hằng số primaryGroupID mặc định
// ----------------------------------------------------------------------------
#define PRIMARY_GROUP_DOMAIN_USERS      513
#define PRIMARY_GROUP_DOMAIN_GUESTS     514
#define PRIMARY_GROUP_DOMAIN_COMPUTERS  515
#define PRIMARY_GROUP_DOMAIN_CONTROLLERS 516

// ----------------------------------------------------------------------------
// Lấy tên object từ DN (phần CN=...)
// ----------------------------------------------------------------------------
char* ExtractObjectName(const char* dn) {
    if (!dn) return NULL;

    const char* cnStart = strstr(dn, "CN=");
    if (!cnStart) {
        cnStart = strstr(dn, "OU=");
        if (!cnStart) {
            cnStart = strstr(dn, "DC=");
            if (!cnStart) return NULL;
        }
    }
    cnStart += 3;

    const char* comma = strchr(cnStart, ',');
    size_t len = comma ? (comma - cnStart) : strlen(cnStart);

    char* name = (char*)malloc(len + 1);
    if (name) {
        strncpy_s(name, len + 1, cnStart, len);
        name[len] = '\0';
    }
    return name;
}

// ----------------------------------------------------------------------------
// Xác định loại object từ DN
// ----------------------------------------------------------------------------
const char* GetObjectType(const char* dn) {
    if (!dn) return "Unknown";

    if (strstr(dn, "CN=Users") || strstr(dn, "CN=Domain Users")) {
        return "Container";
    }
    if (strstr(dn, "OU=")) {
        return "OU";
    }
    if (strstr(dn, "CN=Computers") || strstr(dn, "CN=Domain Computers")) {
        return "Container";
    }
    if (strstr(dn, "CN=Builtin")) {
        return "Container";
    }
    if (strstr(dn, "CN=Domain Controllers")) {
        return "Container";
    }

    if (strstr(dn, "CN=") && !strstr(dn, "OU=")) {
        if (strstr(dn, "CN=Administrator") ||
            strstr(dn, "CN=Guest") ||
            strstr(dn, "CN=krbtgt")) {
            return "User";
        }
        if (strstr(dn, "CN=Domain Admins") ||
            strstr(dn, "CN=Enterprise Admins") ||
            strstr(dn, "CN=Schema Admins")) {
            return "Group";
        }
        return "User";
    }

    return "Unknown";
}

// ----------------------------------------------------------------------------
// Lấy thông tin chi tiết của member (sAMAccountName, objectClass)
// ----------------------------------------------------------------------------
void GetMemberDetails(LDAP* ld, const char* memberDN, char* sAMAccountName, size_t nameSize, char* objectClass, size_t classSize) {
    if (!ld || !memberDN) return;

    if (sAMAccountName) sAMAccountName[0] = '\0';
    if (objectClass) objectClass[0] = '\0';

    char* attrs[] = { (char*)"sAMAccountName", (char*)"objectClass", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)memberDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result == LDAP_SUCCESS) {
        LDAPMessage* entry = ldap_first_entry(ld, searchResult);
        if (entry) {
            if (sAMAccountName) {
                char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
                if (values && values[0]) {
                    strncpy_s(sAMAccountName, nameSize, values[0], _TRUNCATE);
                    ldap_value_freeA(values);
                }
            }
            if (objectClass) {
                char** values = ldap_get_valuesA(ld, entry, (char*)"objectClass");
                if (values && values[0]) {
                    strncpy_s(objectClass, classSize, values[0], _TRUNCATE);
                    ldap_value_freeA(values);
                }
            }
        }
        ldap_msgfree(searchResult);
    }
}

// ============================================================================
// PHẦN CẢI TIẾN: PHÁT HIỆN PRIMARY GROUP
// ============================================================================

// Lấy RID (Relative Identifier) từ SID của group
DWORD GetRidFromGroup(LDAP* ld, const char* groupDN) {
    if (!ld || !groupDN) return 0;

    char* attrs[] = { (char*)"objectSid", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)groupDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        return 0;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (!entry) {
        ldap_msgfree(searchResult);
        return 0;
    }

    struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)"objectSid");
    if (!bvalues || !bvalues[0]) {
        ldap_msgfree(searchResult);
        return 0;
    }

    // Chuyển SID sang string để lấy RID
    PSID pSid = (PSID)bvalues[0]->bv_val;
    LPSTR sidStr = NULL;
    if (!ConvertSidToStringSidA(pSid, &sidStr)) {
        ldap_value_free_len(bvalues);
        ldap_msgfree(searchResult);
        return 0;
    }

    // Lấy RID (phần cuối cùng của SID)
    // Ví dụ: S-1-5-21-xxx-xxx-xxx-512 → RID = 512
    char* lastDash = strrchr(sidStr, '-');
    DWORD rid = 0;
    if (lastDash) {
        rid = atoi(lastDash + 1);
    }

    LocalFree(sidStr);
    ldap_value_free_len(bvalues);
    ldap_msgfree(searchResult);

    return rid;
}

// Kiểm tra xem có object nào sử dụng group làm primary group không
BOOL IsGroupUsedAsPrimary(LDAP* ld, const char* searchBase, DWORD rid) {
    if (!ld || rid == 0) return FALSE;

    // Tìm tất cả users và computers có primaryGroupID = rid
    char filter[512];
    sprintf_s(filter, "(&(|(objectClass=user)(objectClass=computer))(primaryGroupID=%lu))", rid);

    char* attrs[] = { (char*)"distinguishedName", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)searchBase,
        LDAP_SCOPE_SUBTREE,
        filter,
        attrs,
        0,
        &searchResult
    );

    BOOL isUsed = FALSE;
    if (result == LDAP_SUCCESS) {
        int count = ldap_count_entries(ld, searchResult);
        if (count > 0) {
            isUsed = TRUE;
        }
        ldap_msgfree(searchResult);
    }

    return isUsed;
}

// Kiểm tra group có phải Primary Group không (tự động phát hiện)
BOOL IsPrimaryGroupEx(LDAP* ld, const char* groupDN, const char* searchBase) {
    if (!ld || !groupDN) return FALSE;

    // Bước 1: Lấy RID của group
    DWORD rid = GetRidFromGroup(ld, groupDN);
    if (rid == 0) {
        return FALSE;
    }

    // Bước 2: Kiểm tra xem có object nào sử dụng RID này làm primaryGroupID không
    return IsGroupUsedAsPrimary(ld, searchBase, rid);
}

// ----------------------------------------------------------------------------
// Lấy danh sách members từ primaryGroupId
// ----------------------------------------------------------------------------
char** GetMembersByPrimaryGroupId(LDAP* ld, const char* searchBase, DWORD primaryGroupId, int* count) {
    if (!ld || !searchBase) return NULL;

    *count = 0;

    // Xây dựng filter: tìm tất cả users có primaryGroupID = primaryGroupId
    char filter[512];
    sprintf_s(filter, "(&(objectClass=user)(primaryGroupID=%lu))", primaryGroupId);

    char* attrs[] = { (char*)"distinguishedName", (char*)"sAMAccountName", (char*)"objectClass", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)searchBase,
        LDAP_SCOPE_SUBTREE,
        filter,
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        return NULL;
    }

    int entryCount = ldap_count_entries(ld, searchResult);
    if (entryCount == 0) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    char** members = (char**)malloc((entryCount + 1) * sizeof(char*));
    if (!members) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    int index = 0;
    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL && index < entryCount) {
        char** values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
        if (values && values[0]) {
            members[index] = _strdup(values[0]);
            ldap_value_freeA(values);
            index++;
        }
        entry = ldap_next_entry(ld, entry);
    }

    members[index] = NULL;
    *count = index;

    ldap_msgfree(searchResult);
    return members;
}

// ----------------------------------------------------------------------------
// Lấy danh sách computers từ primaryGroupId
// ----------------------------------------------------------------------------
char** GetComputersByPrimaryGroupId(LDAP* ld, const char* searchBase, DWORD primaryGroupId, int* count) {
    if (!ld || !searchBase) return NULL;

    *count = 0;

    char filter[512];
    sprintf_s(filter, "(&(objectClass=computer)(primaryGroupID=%lu))", primaryGroupId);

    char* attrs[] = { (char*)"distinguishedName", (char*)"sAMAccountName", (char*)"objectClass", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)searchBase,
        LDAP_SCOPE_SUBTREE,
        filter,
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        return NULL;
    }

    int entryCount = ldap_count_entries(ld, searchResult);
    if (entryCount == 0) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    char** members = (char**)malloc((entryCount + 1) * sizeof(char*));
    if (!members) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    int index = 0;
    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL && index < entryCount) {
        char** values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
        if (values && values[0]) {
            members[index] = _strdup(values[0]);
            ldap_value_freeA(values);
            index++;
        }
        entry = ldap_next_entry(ld, entry);
    }

    members[index] = NULL;
    *count = index;

    ldap_msgfree(searchResult);
    return members;
}

// ============================================================================
// PHẦN HIỂN THỊ
// ============================================================================

// Hiển thị danh sách thành viên
void DisplayMembers(LDAP* ld, char** memberValues, int memberCount, BOOL showDetails, const char* groupType) {
    if (!memberValues || memberCount == 0) {
        printf("[*] Group has no members\n");
        return;
    }

    printf("[+] Group has %d member(s)", memberCount);
    if (groupType) {
        printf(" (Type: %s)", groupType);
    }
    printf("\n");

    if (showDetails) {
        printf("# | Name                                   | Type  | sAMAccountName\n");
        printf("--|----------------------------------------|-------|----------------\n");

        for (int i = 0; i < memberCount; i++) {
            char name[256] = "[Unknown]";
            char samName[256] = "[Unknown]";
            char objClass[64] = "[Unknown]";

            char* extractedName = ExtractObjectName(memberValues[i]);
            if (extractedName) {
                strncpy_s(name, sizeof(name), extractedName, _TRUNCATE);
                free(extractedName);
            }

            GetMemberDetails(ld, memberValues[i], samName, sizeof(samName), objClass, sizeof(objClass));

            const char* type = GetObjectType(memberValues[i]);
            if (strcmp(objClass, "user") == 0) type = "User";
            else if (strcmp(objClass, "group") == 0) type = "Group";
            else if (strcmp(objClass, "computer") == 0) type = "Computer";
            else if (strcmp(objClass, "organizationalUnit") == 0) type = "OU";

            printf("%2d | %-38s | %-5s | %s\n", i + 1, name, type, samName);
        }
        printf("--|----------------------------------------|-------|----------------\n");
    }
    else {
        printf("Member DN\n");
        printf("========================================\n");
        for (int i = 0; i < memberCount; i++) {
            printf("%s\n", memberValues[i]);
        }
        printf("========================================\n");
    }
}

// ============================================================================
// HÀM XỬ LÝ CHÍNH
// ============================================================================

void GetGroupMembers(const char* groupIdentifier,
    BOOL isGroupDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL showDetails)
{
    if (!groupIdentifier || strlen(groupIdentifier) == 0) {
        fprintf(stderr, "[-] Group identifier is required\n");
        return;
    }

    // Khởi tạo kết nối LDAP
    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, FALSE, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

    // Lấy default naming context
    char* defaultNC = GetDefaultNamingContext(ld, dcHostname);
    if (!defaultNC) {
        fprintf(stderr, "[-] Failed to get default naming context\n");
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    // Phân giải DN của group
    char* groupDN = NULL;
    if (isGroupDN) {
        groupDN = _strdup(groupIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        groupDN = FindObjectDN(ld, groupIdentifier, searchBase);
        if (!groupDN) {
            fprintf(stderr, "[-] Group '%s' not found\n", groupIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] Group DN: %s\n", groupDN);
    }

    char** memberValues = NULL;
    int memberCount = 0;
    char* groupType = NULL;

    // ============================================================
    // BƯỚC 1: KIỂM TRA XEM CÓ PHẢI PRIMARY GROUP KHÔNG
    // ============================================================

    BOOL isPrimary = IsPrimaryGroupEx(ld, groupDN, defaultNC);

    if (isPrimary) {
        // Lấy RID của group
        DWORD rid = GetRidFromGroup(ld, groupDN);
        groupType = (char*)"Primary Group";

        // Xác định loại object dựa trên RID
        if (rid == PRIMARY_GROUP_DOMAIN_USERS || rid == PRIMARY_GROUP_DOMAIN_GUESTS) {
            // User objects
            memberValues = GetMembersByPrimaryGroupId(ld, defaultNC, rid, &memberCount);
            printf("[*] Primary Group for Users (RID: %lu)\n", rid);
        }
        else if (rid == PRIMARY_GROUP_DOMAIN_COMPUTERS || rid == PRIMARY_GROUP_DOMAIN_CONTROLLERS) {
            // Computer objects
            memberValues = GetComputersByPrimaryGroupId(ld, defaultNC, rid, &memberCount);
            printf("[*] Primary Group for Computers (RID: %lu)\n", rid);
        }
        else {
            // Các RID khác (512, 518, 519, hoặc RID do admin tạo)
            // Thử query cả user và computer
            printf("[*] Checking both Users and Computers for RID: %lu\n", rid);

            // Thử với users trước
            memberValues = GetMembersByPrimaryGroupId(ld, defaultNC, rid, &memberCount);
            if (memberCount == 0) {
                // Nếu không có user, thử với computers
                if (memberValues) {
                    free(memberValues);
                    memberValues = NULL;
                }
                memberValues = GetComputersByPrimaryGroupId(ld, defaultNC, rid, &memberCount);
                if (memberCount > 0) {
                    groupType = (char*)"Primary Group (Computers)";
                }
            }
            else {
                groupType = (char*)"Primary Group (Users)";
            }
        }
    }
    else {
        // ============================================================
        // BƯỚC 2: GROUP BÌNH THƯỜNG - QUERY ATTRIBUTE "member"
        // ============================================================

        groupType = (char*)"Normal Group";

        LDAPMessage* searchResult = NULL;
        char* attrs[] = { (char*)"member", NULL };

        ULONG result = ldap_search_sA(
            ld,
            groupDN,
            LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)",
            attrs,
            0,
            &searchResult
        );

        if (result == LDAP_SUCCESS) {
            LDAPMessage* entry = ldap_first_entry(ld, searchResult);
            if (entry) {
                memberValues = ldap_get_valuesA(ld, entry, (char*)"member");
                if (memberValues) {
                    memberCount = 0;
                    while (memberValues[memberCount] != NULL) {
                        memberCount++;
                    }
                }
            }
            ldap_msgfree(searchResult);
        }
        else {
            fprintf(stderr, "[-] Failed to query group members\n");
            PrintLdapError("Query member", result);
        }
    }

    // Hiển thị kết quả
    DisplayMembers(ld, memberValues, memberCount, showDetails, groupType);

    // Dọn dẹp
    if (memberValues) {
        for (int i = 0; i < memberCount; i++) {
            if (memberValues[i]) free(memberValues[i]);
        }
        free(memberValues);
    }
    free(groupDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

// ============================================================================
// MAIN
// ============================================================================

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <group_identifier> <is_group_dn> [search_ou] [dc_address] [show_details]\n"
            "\n"
            "Arguments:\n"
            "  group_identifier  - sAMAccountName or DN of the group\n"
            "  is_group_dn       - 1 if group_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou         - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address        - (optional) DC address (default: auto-discover)\n"
            "  show_details      - (optional) 1 for detailed view, 0 for simple (default: 1)\n"
            "\n"
            "How it works:\n"
            "  - Automatically detects if group is a Primary Group\n"
            "  - For Primary Groups: queries objects with matching primaryGroupID\n"
            "  - For Normal Groups: queries the 'member' attribute\n"
            "\n"
            "Examples:\n"
            "  %s \"Domain Admins\" 0\n"
            "  %s \"Domain Users\" 0          (Primary Group - shows all users)\n"
            "  %s \"Domain Computers\" 0      (Primary Group - shows all computers)\n"
            "  %s \"CN=Domain Admins,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"Domain Admins\" 0 \"\" \"\" 0  (simple view)\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* groupIdentifier = argv[1];
    BOOL isGroupDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL showDetails = (argc > 5) ? (atoi(argv[5]) != 0) : TRUE;

    GetGroupMembers(groupIdentifier, isGroupDN, searchOu, dcAddress, showDetails);
    return 0;
}