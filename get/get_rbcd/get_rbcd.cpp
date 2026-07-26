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
#include "..\\..\\ldap_collection\\acl_common.h"
#include "..\\..\\ldap_collection\\acl_common.cpp"


void DisplayRBCDInfo(LDAP* ld, BERVAL* rbcdBerval, const char* targetDN, const char* defaultNC) {
    if (!rbcdBerval || !rbcdBerval->bv_val || rbcdBerval->bv_len == 0) {
        printf("\n[*] No RBCD configuration found (msDS-AllowedToActOnBehalfOfOtherIdentity is empty)\n");
        return;
    }

    printf("\n[+] RBCD Configuration Found:\n");
    printf("==============================\n");
    printf("[*] Object DN: %s\n", targetDN ? targetDN : "[Unknown]");
    printf("[*] msDS-AllowedToActOnBehalfOfOtherIdentity is set (%d bytes)\n", rbcdBerval->bv_len);

    PSD_INFO sdInfo = ParseSecurityDescriptor((BYTE*)rbcdBerval->bv_val, rbcdBerval->bv_len);
    if (!sdInfo) {
        printf("[*] Could not parse RBCD security descriptor\n");
        return;
    }

    printf("\n[*] Principals allowed to delegate (SIDs):\n");
    BOOL hasEntries = FALSE;

    if (sdInfo->HasDacl && sdInfo->DaclAces && sdInfo->DaclAceCount > 0) {
        for (DWORD i = 0; i < sdInfo->DaclAceCount; i++) {
            PPARSED_ACE_INFO ace = &sdInfo->DaclAces[i];
            if (ace->TrusteeSid) {
                hasEntries = TRUE;
                char* trusteeName = ResolveSidToName(ld, ace->TrusteeSid, defaultNC);
                if (trusteeName) {
                    printf("    [%d] %s (%s)\n", i + 1, trusteeName, ace->TrusteeSid);
                    free(trusteeName);
                }
                else {
                    printf("    [%d] %s\n", i + 1, ace->TrusteeSid);
                }
            }
        }
    }

    if (!hasEntries) {
        printf("    (No principals found in DACL)\n");
    }

    printf("\n[*] Security Descriptor Details:\n");
    printf("--------------------------------\n");
    if (sdInfo->OwnerSid) {
        char* ownerName = ResolveSidToName(ld, sdInfo->OwnerSid, defaultNC);
        if (ownerName) {
            printf("  Owner: %s (%s)\n", ownerName, sdInfo->OwnerSid);
            free(ownerName);
        }
        else {
            printf("  Owner: %s\n", sdInfo->OwnerSid);
        }
    }
    if (sdInfo->GroupSid) {
        char* groupName = ResolveSidToName(ld, sdInfo->GroupSid, defaultNC);
        if (groupName) {
            printf("  Group: %s (%s)\n", groupName, sdInfo->GroupSid);
            free(groupName);
        }
        else {
            printf("  Group: %s\n", sdInfo->GroupSid);
        }
    }
    printf("  Control Flags: 0x%04x\n", sdInfo->ControlFlags);
    printf("  DACL ACE Count: %d\n", sdInfo->DaclAceCount);
    printf("  SACL ACE Count: %d\n", sdInfo->SaclAceCount);

    printf("\n[+] Security Assessment:\n");
    printf("========================\n");
    if (sdInfo->DaclAceCount > 0) {
        printf("RBCD is configured on this object!\n");
        printf("     - Attackers with control over the allowed principals can compromise this object\n");
        printf("     - This is a common privilege escalation vector\n");
        printf("     - Review the list of allowed principals above\n");
        printf("     - Remove any unnecessary entries\n");
    }
    else {
        printf("No RBCD configuration found (secure)\n");
    }

    FreeSecurityDescriptorInfo(sdInfo);
}

void GetRBCD(const char* targetIdentifier,
    BOOL isTargetDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps)
{
    if (!targetIdentifier || strlen(targetIdentifier) == 0) {
        fprintf(stderr, "[-] Target identifier is required\n");
        return;
    }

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

    char* targetDN = NULL;
    if (isTargetDN) {
        LDAPMessage* testResult = NULL;
        ULONG test = ldap_search_sA(ld, (char*)targetIdentifier, LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)", NULL, 0, &testResult);
        if (test != LDAP_SUCCESS) {
            fprintf(stderr, "[-] DN '%s' not found. Please check the DN or use sAMAccountName (is_target_dn=0).\n", targetIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        ldap_msgfree(testResult);
        targetDN = _strdup(targetIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        targetDN = FindObjectDN(ld, targetIdentifier, searchBase);
        if (!targetDN) {
            fprintf(stderr, "[-] Target '%s' not found\n", targetIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] Target DN: %s\n", targetDN);
    }

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"msDS-AllowedToActOnBehalfOfOtherIdentity", NULL };

    ULONG result = ldap_search_sA(
        ld,
        targetDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query RBCD attribute\n");
        PrintLdapError("Query RBCD", result);
        free(targetDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        struct berval** values = ldap_get_values_len(ld, entry, (char*)"msDS-AllowedToActOnBehalfOfOtherIdentity");
        if (values) {
            DisplayRBCDInfo(ld, values[0], targetDN, defaultNC);
            ldap_value_free_len(values);
        }
        else {
            printf("\n[*] No RBCD configuration found (msDS-AllowedToActOnBehalfOfOtherIdentity is empty)\n");
        }
    }
    else {
        fprintf(stderr, "[-] No results returned\n");
    }

    ldap_msgfree(searchResult);
    free(targetDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <target_identifier> <is_target_dn> [search_ou] [dc_address] [use_ldaps]\n"
            "\n"
            "Arguments:\n"
            "  target_identifier  - sAMAccountName or DN of the object (user, computer, or service)\n"
            "  is_target_dn       - 1 if target_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou          - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address         - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps          - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "\n"
            "About RBCD:\n"
            "  - msDS-AllowedToActOnBehalfOfOtherIdentity attribute\n"
            "  - Allows an account to impersonate users to this object\n"
            "  - Common privilege escalation vector (Shadow Credentials)\n"
            "\n"
            "Examples:\n"
            "  %s \"DC2016$\" 0\n"
            "  %s \"CN=DC2016,OU=Domain Controllers,DC=pentest,DC=local\" 1\n"
            "  %s \"Administrator\" 0\n",
            argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* targetIdentifier = argv[1];
    BOOL isTargetDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;

    GetRBCD(targetIdentifier, isTargetDN, searchOu, dcAddress, useLdaps);
    return 0;
}