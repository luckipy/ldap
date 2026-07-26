#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "..\\..\\ldap_collection\\ldap_common.h"
#include "..\\..\\ldap_collection\\ldap_common.cpp"

void DisplayGroupInfo(LDAP* ld, LDAPMessage* entry, char** attrs, int attrCount) {
    if (!entry) return;

    printf("===================================\n");

    printf("[DEBUG] DisplayGroupInfo: attrCount = %d\n", attrCount);
    for (int i = 0; i < attrCount; i++) {
        printf("[DEBUG]   attrs[%d] = '%s'\n", i, attrs[i] ? attrs[i] : "NULL");
    }

    for (int i = 0; i < attrCount; i++) {
        if (attrs[i] != NULL) {
            DisplayAttributeValue(ld, entry, attrs[i]);
        }
    }
}

void GetGroups(const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    const char* attributesStr)
{
    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, useLdaps, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

    char* defaultNC = GetDefaultNamingContext(ld, dcHostname);
    if (!defaultNC) {
        fprintf(stderr, "[-] Failed to get default naming context\n");
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
    printf("[*] Search Base: %s\n", searchBase);

    char* attrs[64];
    char* defaultAttrs[] = { (char*)"distinguishedName" };

    int attrCount = BuildAttributeList((char*)attributesStr, defaultAttrs, 1, attrs, 64);
    

    BOOL needSDFlags = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "ntSecurityDescriptor") == 0) {
            needSDFlags = TRUE;
            break;
        }
    }

    LDAPMessage* searchResult = NULL;
    ULONG result;

    if (needSDFlags) {
        DWORD sdFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        char sdFlagsBuffer[10];
        struct berval sdFlagsValue;
        LDAPControlA* sdFlagsControl = BuildSDFlagsControl(sdFlags, sdFlagsBuffer, &sdFlagsValue);

        if (!sdFlagsControl) {
            fprintf(stderr, "[-] Failed to build SD_FLAGS control\n");
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }

        LDAPControlA* serverControls[] = { sdFlagsControl, NULL };

        result = ldap_search_ext_s(
            ld,
            (char*)searchBase,
            LDAP_SCOPE_SUBTREE,
            (char*)"(objectClass=group)",
            attrs,
            0,
            serverControls,
            NULL,
            NULL,
            0,
            &searchResult
        );
    }
    else {
        result = ldap_search_sA(
            ld,
            (char*)searchBase,
            LDAP_SCOPE_SUBTREE,
            (char*)"(objectClass=group)",
            attrs,
            0,
            &searchResult
        );
    }

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for groups (Error: 0x%x)\n", result);
        PrintLdapError("Search groups", result);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    int groupCount = ldap_count_entries(ld, searchResult);
    printf("[+] Found %d group(s):\n\n", groupCount);

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    int index = 0;
    while (entry != NULL) {
        index++;
        DisplayGroupInfo(ld, entry, attrs, attrCount);
        entry = ldap_next_entry(ld, entry);
    }

    ldap_msgfree(searchResult);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 5) {
        fprintf(stderr,
            "Usage: %s <search_ou> <dc_address> <use_ldaps> <attributes>\n"
            "Example: %s \"\" \"\" 0 \"distinguishedName,sAMAccountName\"\n"
            "Example: %s \"DC=pentest,DC=local\" \"\" 0 \"distinguishedName,ntSecurityDescriptor\"\n",
            argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* searchOu = argv[1];
    const char* dcAddress = argv[2];
    BOOL useLdaps = (atoi(argv[3]) != 0);
    const char* attributesStr = argv[4];

    GetGroups(searchOu, dcAddress, useLdaps, attributesStr);
    return 0;
}