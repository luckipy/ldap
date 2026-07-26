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

void DisplayObjectSecurityInfo(LDAP* ld, const char* targetDN, const char* objectSidStr,
    PSD_INFO sdInfo, BOOL resolveNames, const char* defaultNC) {
    if (!sdInfo) return;

    printf("\n");
    printf("==========================================\n");
    printf("SECURITY DESCRIPTOR FOR: %s\n", targetDN ? targetDN : "[Unknown]");
    if (objectSidStr) {
        printf("Object SID: %s\n", objectSidStr);
    }
    printf("==========================================\n");

    // Resolve SID names if requested
    if (resolveNames && ld && defaultNC) {
        printf("\n[*] Resolving SIDs to names...\n");

        if (sdInfo->OwnerSid) {
            sdInfo->OwnerName = ResolveSidToName(ld, sdInfo->OwnerSid, defaultNC);
        }
        if (sdInfo->GroupSid) {
            sdInfo->GroupName = ResolveSidToName(ld, sdInfo->GroupSid, defaultNC);
        }
        if (sdInfo->DaclAces) {
            for (DWORD i = 0; i < sdInfo->DaclAceCount; i++) {
                if (sdInfo->DaclAces[i].TrusteeSid) {
                    sdInfo->DaclAces[i].TrusteeName = ResolveSidToName(ld,
                        sdInfo->DaclAces[i].TrusteeSid, defaultNC);
                }
            }
        }
        if (sdInfo->SaclAces) {
            for (DWORD i = 0; i < sdInfo->SaclAceCount; i++) {
                if (sdInfo->SaclAces[i].TrusteeSid) {
                    sdInfo->SaclAces[i].TrusteeName = ResolveSidToName(ld,
                        sdInfo->SaclAces[i].TrusteeSid, defaultNC);
                }
            }
        }
    }

    // Display security descriptor
    PrintSecurityDescriptorInfo(sdInfo, targetDN, objectSidStr);
}

void GetObjectSD(const char* objectIdentifier,
    BOOL isObjectDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    BOOL resolveNames)
{
    if (!objectIdentifier || strlen(objectIdentifier) == 0) {
        fprintf(stderr, "[-] Object identifier is required\n");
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
    if (isObjectDN) {
        targetDN = _strdup(objectIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        targetDN = FindObjectDN(ld, objectIdentifier, searchBase);
        if (!targetDN) {
            fprintf(stderr, "[-] Object '%s' not found\n", objectIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] Object DN: %s\n", targetDN);
    }

    printf("[*] Reading security descriptor...\n");
    BERVAL* sdBerval = ReadSecurityDescriptor(ld, targetDN);
    if (!sdBerval) {
        fprintf(stderr, "[-] Failed to read security descriptor\n");
        free(targetDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    printf("[+] Read security descriptor (%d bytes)\n", sdBerval->bv_len);

    PSID pObjectSid = GetObjectSid(ld, targetDN);
    char* objectSidStr = NULL;
    if (pObjectSid) {
        objectSidStr = SidToString(pObjectSid);
        if (objectSidStr) {
            printf("[+] Object SID: %s\n", objectSidStr);
        }
        free(pObjectSid);
    }

    // Parse Security Descriptor
    printf("[*] Parsing security descriptor...\n");
    PSD_INFO sdInfo = ParseSecurityDescriptor((BYTE*)sdBerval->bv_val, sdBerval->bv_len);
    if (!sdInfo) {
        fprintf(stderr, "[-] Failed to parse security descriptor\n");
        if (objectSidStr) free(objectSidStr);
        free(sdBerval->bv_val);
        free(sdBerval);
        free(targetDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    DisplayObjectSecurityInfo(ld, targetDN, objectSidStr, sdInfo, resolveNames, defaultNC);

    if (sdInfo) {
        FreeSecurityDescriptorInfo(sdInfo);
    }
    if (objectSidStr) free(objectSidStr);
    free(sdBerval->bv_val);
    free(sdBerval);
    free(targetDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <object_identifier> <is_object_dn> [search_ou] [dc_address] [use_ldaps] [resolve_names]\n"
            "\n"
            "Arguments:\n"
            "  object_identifier  - sAMAccountName or DN of the object\n"
            "  is_object_dn       - 1 if object_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou          - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address         - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps          - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "  resolve_names      - (optional) 1 to resolve SIDs to names, 0 for SIDs only (default: 1)\n"
            "\n"
            "Examples:\n"
            "  %s \"Administrator\" 0\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0 1\n"
            "  %s \"CN=Administrator,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"Domain Admins\" 0 \"\" \"\" 0 1\n"
            "  %s \"test\" 0 \"OU=Users,DC=pentest,DC=local\" \"\" 0 1\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0 0  (SIDs only, no name resolution)\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* objectIdentifier = argv[1];
    BOOL isObjectDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;
    BOOL resolveNames = (argc > 6) ? (atoi(argv[6]) != 0) : TRUE;

    GetObjectSD(objectIdentifier, isObjectDN, searchOu, dcAddress, useLdaps, resolveNames);
    return 0;
}