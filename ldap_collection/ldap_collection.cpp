#define _CRT_SECURE_NO_WARNINGS
#include "ldap_common.h"

int main(int argc, char* argv[]) {
    LDAP* ld = NULL;
    char* dcHost = NULL;
    char* defaultNC = NULL;

    printf("[*] Starting LDAP test...\n");

    // Khởi tạo kết nối LDAP
    ld = InitializeLDAPConnection(NULL, FALSE, &dcHost);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return 1;
    }

    // Lấy default naming context
    defaultNC = GetDefaultNamingContext(ld, dcHost);
    if (defaultNC) {
        printf("[+] Default Naming Context: %s\n", defaultNC);
        free(defaultNC);
    }

    // Dọn dẹp
    CleanupLDAP(ld);
    if (dcHost) free(dcHost);

    printf("[*] Done.\n");
    return 0;
}