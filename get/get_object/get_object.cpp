#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <winber.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sddl.h>
#include <time.h>

#include "..\\..\\ldap_collection\\ldap_common.h"
#include "..\\..\\ldap_collection\\ldap_common.cpp"
#include "..\\..\\ldap_collection\\acl_common.h"
#include "..\\..\\ldap_collection\\acl_common.cpp"

void FormatFileTime(ULONGLONG fileTime, char* buffer, size_t bufferSize) {
    if (fileTime == 0 || fileTime == 0x7FFFFFFFFFFFFFFF) {
        snprintf(buffer, bufferSize, "Never");
        return;
    }

    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(fileTime & 0xFFFFFFFF);
    ft.dwHighDateTime = (DWORD)(fileTime >> 32);

    SYSTEMTIME st;
    if (FileTimeToSystemTime(&ft, &st)) {
        snprintf(buffer, bufferSize, "%04d-%02d-%02d %02d:%02d:%02d",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
    else {
        snprintf(buffer, bufferSize, "Invalid");
    }
}

void FormatLDAPTime(const char* ldapTime, char* buffer, size_t bufferSize) {
    if (!ldapTime || strlen(ldapTime) < 14) {
        snprintf(buffer, bufferSize, "%s", ldapTime ? ldapTime : "Unknown");
        return;
    }
    // Format: YYYYMMDDHHMMSS.0Z
    char year[5], month[3], day[3], hour[3], min[3], sec[3];
    strncpy_s(year, ldapTime, 4);
    strncpy_s(month, ldapTime + 4, 2);
    strncpy_s(day, ldapTime + 6, 2);
    strncpy_s(hour, ldapTime + 8, 2);
    strncpy_s(min, ldapTime + 10, 2);
    strncpy_s(sec, ldapTime + 12, 2);
    snprintf(buffer, bufferSize, "%s-%s-%s %s:%s:%s", year, month, day, hour, min, sec);
}

BOOL IsTimeAttribute(const char* attrName) {
    if (!attrName) return FALSE;
    const char* timeAttrs[] = {
        "whenCreated", "whenChanged", "lastLogon", "lastLogoff", "lastLogonTimestamp",
        "pwdLastSet", "accountExpires", "badPasswordTime", "dSCorePropagationData",
        "lockoutTime", "lastBadPasswordAttempt", "lastSuccessfulInteractiveLogon",
        "lastUnsuccessfulInteractiveLogon", "msDS-UserPasswordExpiryTimeComputed",
        "msDS-UserPasswordExpiryTimeCalculated", "msDS-UserAccountControlComputed",
        NULL
    };
    for (int i = 0; timeAttrs[i] != NULL; i++) {
        if (_stricmp(attrName, timeAttrs[i]) == 0) return TRUE;
    }
    return FALSE;
}

void DisplayAttribute(LDAP* ld, LDAPMessage* entry, const char* attrName, BOOL showBinary) {
    if (!ld || !entry || !attrName) {
        printf("%s: <invalid>\n", attrName ? attrName : "NULL");
        return;
    }

    BOOL isBinary = (_stricmp(attrName, "objectGUID") == 0 ||
        _stricmp(attrName, "objectSid") == 0 ||
        _stricmp(attrName, "objectSID") == 0 ||
        _stricmp(attrName, "sIDHistory") == 0 ||
        _stricmp(attrName, "ntSecurityDescriptor") == 0);

    BOOL isTime = IsTimeAttribute(attrName);

    if (isBinary) {
        struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)attrName);
        if (bvalues && bvalues[0]) {
            if (_stricmp(attrName, "sIDHistory") == 0) {
                int count = 0;
                while (bvalues[count] != NULL) count++;
                if (count > 1) {
                    printf("%s (multiple):\n", attrName);
                }
                for (int j = 0; j < count; j++) {
                    PSID pSid = (PSID)bvalues[j]->bv_val;
                    LPSTR sidStr = NULL;
                    if (ConvertSidToStringSidA(pSid, &sidStr)) {
                        if (count > 1) {
                            printf("  [%d] %s\n", j + 1, sidStr);
                        }
                        else {
                            printf("%s: %s\n", attrName, sidStr);
                        }
                        LocalFree(sidStr);
                    }
                    else {
                        // Fallback hex
                        printf("%s (hex): ", attrName);
                        for (int k = 0; k < bvalues[j]->bv_len && k < 32; k++) {
                            printf("%02x", (BYTE)bvalues[j]->bv_val[k]);
                        }
                        if (bvalues[j]->bv_len > 32) printf("...");
                        printf("\n");
                    }
                }
            }
            else if (_stricmp(attrName, "objectGUID") == 0) {
                if (bvalues[0]->bv_len >= 16) {
                    char guidStr[64];
                    FormatGUID((BYTE*)bvalues[0]->bv_val, guidStr);
                    printf("%s: %s\n", attrName, guidStr);
                }
                else {
                    printf("%s: <invalid GUID>\n", attrName);
                }
            }
            else if (_stricmp(attrName, "objectSid") == 0 || _stricmp(attrName, "objectSID") == 0) {
                if (bvalues[0]->bv_len >= 8) {
                    char sidStr[256];
                    FormatSID((BYTE*)bvalues[0]->bv_val, bvalues[0]->bv_len, sidStr);
                    printf("%s: %s\n", attrName, sidStr);
                }
                else {
                    printf("%s: <invalid SID>\n", attrName);
                }
            }
            else if (_stricmp(attrName, "ntSecurityDescriptor") == 0) {
                if (showBinary) {
                    LPSTR sddlString = NULL;
                    ULONG sddlLen = 0;
                    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(
                        (PSECURITY_DESCRIPTOR)bvalues[0]->bv_val,
                        1,
                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                        &sddlString, &sddlLen)) {
                        printf("%s: %s\n", attrName, sddlString);
                        LocalFree(sddlString);
                    }
                    else {
                        printf("%s (hex): ", attrName);
                        for (int k = 0; k < bvalues[0]->bv_len && k < 32; k++) {
                            printf("%02x", (BYTE)bvalues[0]->bv_val[k]);
                        }
                        if (bvalues[0]->bv_len > 32) printf("...");
                        printf("\n");
                    }
                }
            }
            ldap_value_free_len(bvalues);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
    else if (isTime) {
        char** values = ldap_get_valuesA(ld, entry, (char*)attrName);
        if (values && values[0]) {
            BOOL isNumeric = TRUE;
            for (const char* p = values[0]; *p; p++) {
                if (*p < '0' || *p > '9') { isNumeric = FALSE; break; }
            }
            if (isNumeric && strlen(values[0]) >= 18) {
                ULONGLONG ft = _strtoui64(values[0], NULL, 10);
                char timeStr[64];
                FormatFileTime(ft, timeStr, sizeof(timeStr));
                printf("%s: %s\n", attrName, timeStr);
            }
            else if (strlen(values[0]) >= 14 && values[0][8] >= '0' && values[0][8] <= '9') {
                // LDAP generalized time (YYYYMMDDHHMMSS...)
                char timeStr[64];
                FormatLDAPTime(values[0], timeStr, sizeof(timeStr));
                printf("%s: %s\n", attrName, timeStr);
            }
            else {
                printf("%s: %s\n", attrName, values[0]);
            }
            ldap_value_freeA(values);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
    else {
        char** values = ldap_get_valuesA(ld, entry, (char*)attrName);
        if (values && values[0]) {
            printf("%s: %s\n", attrName, values[0]);
            for (int j = 1; values[j] != NULL; j++) {
                printf("%s: %s\n", "", values[j]);
            }
            ldap_value_freeA(values);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
}

void GetAllAttributes(const char* objectIdentifier,
    BOOL isObjectDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    BOOL showBinary,
    BOOL jsonOutput)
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

    char* objectDN = NULL;
    if (isObjectDN) {
        LDAPMessage* testResult = NULL;
        ULONG test = ldap_search_sA(ld, (char*)objectIdentifier, LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)", NULL, 0, &testResult);
        if (test != LDAP_SUCCESS) {
            fprintf(stderr, "[-] DN '%s' not found. Please check the DN or use sAMAccountName (is_object_dn=0).\n", objectIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        ldap_msgfree(testResult);
        objectDN = _strdup(objectIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        objectDN = FindObjectDN(ld, objectIdentifier, searchBase);
        if (!objectDN) {
            fprintf(stderr, "[-] Object '%s' not found\n", objectIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] Object DN: %s\n", objectDN);
    }

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"*", NULL };

    ULONG result = ldap_search_sA(ld, objectDN, LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)", attrs, 0, &searchResult);

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query object\n");
        PrintLdapError("Query object", result);
        free(objectDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        printf("\n[+] Object Attributes (DN: %s)\n", objectDN);
        printf("========================================\n");

        BerElement* ber = NULL;
        char* attribute = ldap_first_attributeA(ld, entry, &ber);
        if (!attribute) {
            printf("  No attributes found (or no permission to read)\n");
        }
        while (attribute != NULL) {
            DisplayAttribute(ld, entry, attribute, showBinary);
            ldap_memfreeA(attribute);
            attribute = ldap_next_attributeA(ld, entry, ber);
        }
        if (ber) ber_free(ber, 0);
        printf("========================================\n");
    }

    ldap_msgfree(searchResult);
    free(objectDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <object_identifier> <is_object_dn> [search_ou] [dc_address] [use_ldaps] [show_binary] [json_output]\n"
            "\n"
            "Arguments:\n"
            "  object_identifier  - sAMAccountName or DN of the object\n"
            "  is_object_dn       - 1 if object_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou          - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address         - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps          - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "  show_binary        - (optional) 1 to show binary attributes, 0 to hide (default: 0)\n"
            "  json_output        - (optional) 1 for JSON output, 0 for formatted (default: 0)\n"
            "\n"
            "Examples:\n"
            "  %s \"Administrator\" 0\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0 1\n"
            "  %s \"test\" 0 \"OU=Users,DC=pentest,DC=local\" \"\" 0\n"
            "  %s \"CN=Administrator,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0 1 1  (show binary + JSON output)\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* objectIdentifier = argv[1];
    BOOL isObjectDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;
    BOOL showBinary = (argc > 6) ? (atoi(argv[6]) != 0) : FALSE;
    BOOL jsonOutput = (argc > 7) ? (atoi(argv[7]) != 0) : FALSE;

    GetAllAttributes(objectIdentifier, isObjectDN, searchOu, dcAddress, useLdaps, showBinary, jsonOutput);
    return 0;
}