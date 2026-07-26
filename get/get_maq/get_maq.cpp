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

void ExplainMAQ(int maqValue) {
    printf("\n[+] MAQ Explanation:\n");
    printf("====================\n");
    printf("  ms-DS-MachineAccountQuota: %d\n", maqValue);

    if (maqValue == 0) {
        printf("MAQ is set to 0 - Domain users CANNOT create computer accounts!\n");
        printf("      (This is the recommended security setting)\n");
    }
    else if (maqValue == 10) {
        printf("MAQ is set to 10 - Default value for Windows domains\n");
        printf("      Domain users can create up to 10 computer accounts\n");
    }
    else if (maqValue > 10) {
        printf("MAQ is HIGH (%d) - Users can create many computer accounts\n", maqValue);
        printf("      This could be a security risk (potential for Golden Ticket attacks)\n");
        printf("      Consider reducing to 0 or a lower value\n");
    }
    else if (maqValue < 10 && maqValue > 0) {
        printf("MAQ is set to %d - Domain users can create %d computer account(s)\n",
            maqValue, maqValue);
    }
    printf("====================\n");
}


void ShowMAQRecommendations(int maqValue) {
    printf("\n[+] Security Recommendations:\n");
    printf("=============================\n");

    if (maqValue > 0) {
        printf("Users can create computer accounts:\n");
        printf("      - Each user can join up to %d computers to the domain\n", maqValue);
        printf("      - Risk: Attackers can create computer accounts for attacks\n");
        printf("      - Risk: Potential for Golden Ticket attacks\n");
        printf("      - Recommendation: Set MAQ to 0 if possible\n");
        printf("      - To change: Set 'ms-DS-MachineAccountQuota' to 0\n");
    }
    else {
        printf("MAQ is 0 - Users cannot create computer accounts\n");
        printf("      - This is the recommended security setting\n");
        printf("      - Prevents attackers from creating computer accounts\n");
    }
    printf("=============================\n");
}

void GetMAQ(const char* dcAddress, BOOL useLdaps, BOOL showDetails) {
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

    LDAPMessage* searchResult = NULL;
    char* attrs[] = {
        (char*)"ms-DS-MachineAccountQuota",
        (char*)"distinguishedName",
        NULL
    };

    ULONG result = ldap_search_sA(
        ld,
        defaultNC,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query machine account quota\n");
        PrintLdapError("Query MAQ", result);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        char** dnValues = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
        if (dnValues && dnValues[0]) {
            printf("[+] Domain DN: %s\n", dnValues[0]);
            ldap_value_freeA(dnValues);
        }

        char** maqValues = ldap_get_valuesA(ld, entry, (char*)"ms-DS-MachineAccountQuota");
        if (maqValues && maqValues[0]) {
            int maqValue = atoi(maqValues[0]);
            printf("[+] ms-DS-MachineAccountQuota (MAQ): %d\n", maqValue);

            if (showDetails) {
                ExplainMAQ(maqValue);
                ShowMAQRecommendations(maqValue);
            }

            ldap_value_freeA(maqValues);
        }
        else {
            printf("[*] ms-DS-MachineAccountQuota attribute not found or not set\n");
            printf("[*] Default MAQ is usually 10 for Windows domains\n");
            printf("[*] To check: Ensure you have read permissions on the domain object\n");
        }
    }
    else {
        fprintf(stderr, "[-] No results returned\n");
    }

    printf("\n[+] Connection Information:\n");
    printf("===========================\n");
    printf("  Connected DC: %s\n", dcHostname ? dcHostname : "Unknown");
    printf("  LDAPS: %s\n", useLdaps ? "Yes" : "No");
    printf("  Search Base: %s\n", defaultNC);
    printf("===========================\n");

    ldap_msgfree(searchResult);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s <dc_address> [use_ldaps] [show_details]\n"
            "\n"
            "Arguments:\n"
            "  dc_address    - DC address (empty = auto-discover)\n"
            "  use_ldaps     - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "  show_details  - (optional) 1 for detailed output with recommendations, 0 for simple (default: 0)\n"
            "\n"
            "About MAQ (ms-DS-MachineAccountQuota):\n"
            "  - Controls how many computer accounts a domain user can create\n"
            "  - Default: 10 for Windows domains\n"
            "  - Security recommendation: Set to 0 to prevent attacks\n"
            "  - Used in: Golden Ticket attacks, domain compromise\n"
            "\n"
            "Examples:\n"
            "  %s \"\" 0\n"
            "  %s \"\" 0 1\n"
            "  %s \"DC2016.pentest.local\" 0 1\n"
            "  %s \"\" 1 1  (using LDAPS)\n",
            argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* dcAddress = argv[1];
    BOOL useLdaps = (argc > 2) ? (atoi(argv[2]) != 0) : FALSE;
    BOOL showDetails = (argc > 3) ? (atoi(argv[3]) != 0) : FALSE;

    GetMAQ(dcAddress, useLdaps, showDetails);
    return 0;
}