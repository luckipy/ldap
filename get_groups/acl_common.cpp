// Ép buộc dùng ANSI
#undef UNICODE
#undef _UNICODE
#define _MBCS

#define _CRT_SECURE_NO_WARNINGS

// ============================================================================
// LINK THƯ VIỆN
// ============================================================================
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "wldap32.lib")

#include "acl_common.h"

// ============================================================================
// HÀM TIỆN ÍCH CHUNG
// ============================================================================

// Kiểm tra xem buffer có phải Security Descriptor hợp lệ không
BOOL IsValidSecurityDescriptor(PSECURITY_DESCRIPTOR pSD) {
    if (!pSD) return FALSE;

    // Kiểm tra revision
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(pSD, &control, &revision)) {
        return FALSE;
    }

    // Revision phải là 1
    if (revision != 1) {
        return FALSE;
    }

    // Kiểm tra Owner
    PSID pOwner = NULL;
    BOOL ownerDefaulted = FALSE;
    if (!GetSecurityDescriptorOwner(pSD, &pOwner, &ownerDefaulted)) {
        return FALSE;
    }

    // Kiểm tra Group
    PSID pGroup = NULL;
    BOOL groupDefaulted = FALSE;
    if (!GetSecurityDescriptorGroup(pSD, &pGroup, &groupDefaulted)) {
        return FALSE;
    }

    return TRUE;
}

BOOL IsDCSyncKeyword(const char* str) {
    if (!str || strlen(str) == 0) return FALSE;
    char buffer[256];
    strncpy_s(buffer, sizeof(buffer), str, _TRUNCATE);
    for (char* p = buffer; *p; ++p) *p = tolower(*p);
    return (strstr(buffer, "dcsync") != NULL ||
        strstr(buffer, "replication-get-changes") != NULL);
}

// ============================================================================
// ĐỌC / GHI SECURITY DESCRIPTOR QUA LDAP
// ============================================================================

BERVAL* ReadSecurityDescriptor(LDAP* ld, const char* objectDN) {
    if (!ld || !objectDN) return NULL;

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"ntSecurityDescriptor", NULL };
    struct berval** values = NULL;
    BERVAL* sdBerval = NULL;

    DWORD sdFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    char sdFlagsBuffer[10];
    struct berval sdFlagsValue;
    LDAPControlA* sdFlagsControl = BuildSDFlagsControl(sdFlags, sdFlagsBuffer, &sdFlagsValue);
    LDAPControlA* serverControls[] = { sdFlagsControl, NULL };

    ULONG result = ldap_search_ext_s(ld, (char*)objectDN, LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)", attrs, 0,
        serverControls, NULL, NULL, 0, &searchResult);

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for ntSecurityDescriptor (0x%x)\n", result);
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (!entry) {
        fprintf(stderr, "[-] Object not found\n");
        ldap_msgfree(searchResult);
        return NULL;
    }

    values = ldap_get_values_len(ld, entry, (char*)"ntSecurityDescriptor");
    if (!values || !values[0]) {
        fprintf(stderr, "[-] Failed to retrieve ntSecurityDescriptor\n");
        ldap_msgfree(searchResult);
        return NULL;
    }

    sdBerval = (BERVAL*)malloc(sizeof(BERVAL));
    if (sdBerval) {
        sdBerval->bv_len = values[0]->bv_len;
        sdBerval->bv_val = (char*)malloc(sdBerval->bv_len);
        if (sdBerval->bv_val) {
            memcpy(sdBerval->bv_val, values[0]->bv_val, sdBerval->bv_len);
        }
        else {
            free(sdBerval);
            sdBerval = NULL;
        }
    }

    ldap_value_free_len(values);
    ldap_msgfree(searchResult);
    return sdBerval;
}

BOOL WriteSecurityDescriptor(LDAP* ld, const char* objectDN, BERVAL* sdBerval) {
    if (!ld || !objectDN || !sdBerval) return FALSE;

    struct berval* values[] = { sdBerval, NULL };
    LDAPModA sdMod;
    sdMod.mod_op = LDAP_MOD_REPLACE | LDAP_MOD_BVALUES;
    sdMod.mod_type = (char*)"ntSecurityDescriptor";
    sdMod.mod_vals.modv_bvals = values;

    LDAPModA* mods[] = { &sdMod, NULL };
    ULONG result = ldap_modify_s(ld, (char*)objectDN, mods);

    if (result == LDAP_SUCCESS) {
        printf("[+] Successfully updated ntSecurityDescriptor\n");
        return TRUE;
    }
    else {
        fprintf(stderr, "[-] Failed to update ntSecurityDescriptor (0x%x)\n", result);
        return FALSE;
    }
}

// ============================================================================
// PHÂN TÍCH SECURITY DESCRIPTOR
// ============================================================================

PSD_INFO ParseSecurityDescriptor(BYTE* sdBuffer, DWORD sdLength) {
    if (!sdBuffer || sdLength == 0) return NULL;

    PSECURITY_DESCRIPTOR pSD = (PSECURITY_DESCRIPTOR)sdBuffer;
    PSD_INFO sdInfo = (PSD_INFO)malloc(sizeof(SD_INFO));
    if (!sdInfo) return NULL;
    memset(sdInfo, 0, sizeof(SD_INFO));

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(pSD, &control, &revision)) {
        fprintf(stderr, "[-] Failed to get security descriptor control\n");
        free(sdInfo);
        return NULL;
    }
    sdInfo->ControlFlags = control;

    PSID pOwner = NULL;
    BOOL ownerDefaulted = FALSE;
    if (GetSecurityDescriptorOwner(pSD, &pOwner, &ownerDefaulted) && pOwner) {
        sdInfo->OwnerSid = SidToString(pOwner);
    }

    PSID pGroup = NULL;
    BOOL groupDefaulted = FALSE;
    if (GetSecurityDescriptorGroup(pSD, &pGroup, &groupDefaulted) && pGroup) {
        sdInfo->GroupSid = SidToString(pGroup);
    }

    PACL pDacl = NULL;
    BOOL daclPresent = FALSE, daclDefaulted = FALSE;
    if (GetSecurityDescriptorDacl(pSD, &daclPresent, &pDacl, &daclDefaulted)) {
        sdInfo->HasDacl = daclPresent;
        if (daclPresent && pDacl) {
            ACL_SIZE_INFORMATION aclSizeInfo;
            if (GetAclInformation(pDacl, &aclSizeInfo, sizeof(aclSizeInfo), AclSizeInformation)) {
                sdInfo->DaclAceCount = aclSizeInfo.AceCount;
                if (aclSizeInfo.AceCount > 0) {
                    sdInfo->DaclAces = (PARSED_ACE_INFO*)malloc(sizeof(PARSED_ACE_INFO) * aclSizeInfo.AceCount);
                    if (sdInfo->DaclAces) {
                        memset(sdInfo->DaclAces, 0, sizeof(PARSED_ACE_INFO) * aclSizeInfo.AceCount);
                        for (DWORD i = 0; i < aclSizeInfo.AceCount; i++) {
                            PACE_HEADER pAce = NULL;
                            if (GetAce(pDacl, i, (LPVOID*)&pAce)) {
                                ParseAce(pAce, &sdInfo->DaclAces[i]);
                            }
                        }
                    }
                }
            }
        }
    }

    PACL pSacl = NULL;
    BOOL saclPresent = FALSE, saclDefaulted = FALSE;
    if (GetSecurityDescriptorSacl(pSD, &saclPresent, &pSacl, &saclDefaulted)) {
        sdInfo->HasSacl = saclPresent;
        if (saclPresent && pSacl) {
            ACL_SIZE_INFORMATION aclSizeInfo;
            if (GetAclInformation(pSacl, &aclSizeInfo, sizeof(aclSizeInfo), AclSizeInformation)) {
                sdInfo->SaclAceCount = aclSizeInfo.AceCount;
                if (aclSizeInfo.AceCount > 0) {
                    sdInfo->SaclAces = (PARSED_ACE_INFO*)malloc(sizeof(PARSED_ACE_INFO) * aclSizeInfo.AceCount);
                    if (sdInfo->SaclAces) {
                        memset(sdInfo->SaclAces, 0, sizeof(PARSED_ACE_INFO) * aclSizeInfo.AceCount);
                        for (DWORD i = 0; i < aclSizeInfo.AceCount; i++) {
                            PACE_HEADER pAce = NULL;
                            if (GetAce(pSacl, i, (LPVOID*)&pAce)) {
                                ParseAce(pAce, &sdInfo->SaclAces[i]);
                            }
                        }
                    }
                }
            }
        }
    }

    return sdInfo;
}

void FreeSecurityDescriptorInfo(PSD_INFO sdInfo) {
    if (!sdInfo) return;

    free(sdInfo->OwnerSid);
    free(sdInfo->OwnerName);
    free(sdInfo->GroupSid);
    free(sdInfo->GroupName);

    if (sdInfo->DaclAces) {
        for (DWORD i = 0; i < sdInfo->DaclAceCount; i++) {
            free(sdInfo->DaclAces[i].TrusteeSid);
            free(sdInfo->DaclAces[i].TrusteeName);
        }
        free(sdInfo->DaclAces);
    }

    if (sdInfo->SaclAces) {
        for (DWORD i = 0; i < sdInfo->SaclAceCount; i++) {
            free(sdInfo->SaclAces[i].TrusteeSid);
            free(sdInfo->SaclAces[i].TrusteeName);
        }
        free(sdInfo->SaclAces);
    }

    free(sdInfo);
}

// ============================================================================
// PHÂN TÍCH ACE
// ============================================================================

BOOL ParseAce(PACE_HEADER aceHeader, PPARSED_ACE_INFO parsedAce) {
    if (!aceHeader || !parsedAce) return FALSE;

    parsedAce->AceType = aceHeader->AceType;
    parsedAce->AceFlags = aceHeader->AceFlags;
    parsedAce->IsObjectAce = (aceHeader->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
        aceHeader->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
        aceHeader->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE);

    if (parsedAce->IsObjectAce) {
        PACCESS_ALLOWED_OBJECT_ACE pObjectAce = (PACCESS_ALLOWED_OBJECT_ACE)aceHeader;
        parsedAce->Mask = pObjectAce->Mask;
        parsedAce->HasObjectType = (pObjectAce->Flags & ACE_OBJECT_TYPE_PRESENT) != 0;
        parsedAce->HasInheritedObjectType = (pObjectAce->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) != 0;
        if (parsedAce->HasObjectType) {
            memcpy(&parsedAce->ObjectType, &pObjectAce->ObjectType, sizeof(GUID));
        }
        if (parsedAce->HasInheritedObjectType) {
            memcpy(&parsedAce->InheritedObjectType, &pObjectAce->InheritedObjectType, sizeof(GUID));
        }
        PSID pSid = GetSidFromAce(aceHeader);
        if (pSid) {
            parsedAce->TrusteeSid = SidToString(pSid);
        }
    }
    else {
        PACCESS_ALLOWED_ACE pAce = (PACCESS_ALLOWED_ACE)aceHeader;
        parsedAce->Mask = pAce->Mask;
        PSID pSid = (PSID)&pAce->SidStart;
        parsedAce->TrusteeSid = SidToString(pSid);
    }

    return TRUE;
}

PSID GetSidFromAce(PACE_HEADER aceHeader) {
    if (!aceHeader) return NULL;

    if (aceHeader->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
        aceHeader->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
        aceHeader->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE) {
        BYTE* pSidLocation = (BYTE*)aceHeader + sizeof(ACE_HEADER) + sizeof(ACCESS_MASK) + sizeof(DWORD);
        DWORD* pFlags = (DWORD*)((BYTE*)aceHeader + sizeof(ACE_HEADER) + sizeof(ACCESS_MASK));
        if (*pFlags & ACE_OBJECT_TYPE_PRESENT) pSidLocation += sizeof(GUID);
        if (*pFlags & ACE_INHERITED_OBJECT_TYPE_PRESENT) pSidLocation += sizeof(GUID);
        return (PSID)pSidLocation;
    }
    else {
        PACCESS_ALLOWED_ACE pAce = (PACCESS_ALLOWED_ACE)aceHeader;
        return (PSID)&pAce->SidStart;
    }
}

// ============================================================================
// CHUYỂN ĐỔI TYPE/FLAGS SANG CHUỖI
// ============================================================================

char* GetAceTypeString(BYTE aceType) {
    switch (aceType) {
    case ACCESS_ALLOWED_ACE_TYPE:          return (char*)"Allow";
    case ACCESS_DENIED_ACE_TYPE:           return (char*)"Deny";
    case SYSTEM_AUDIT_ACE_TYPE:            return (char*)"Audit";
    case SYSTEM_ALARM_ACE_TYPE:            return (char*)"Alarm";
    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:   return (char*)"AllowObject";
    case ACCESS_DENIED_OBJECT_ACE_TYPE:    return (char*)"DenyObject";
    case SYSTEM_AUDIT_OBJECT_ACE_TYPE:     return (char*)"AuditObject";
    default:                               return (char*)"Unknown";
    }
}

char* GetAceFlagsString(BYTE aceFlags) {
    static char flagsBuffer[256];
    flagsBuffer[0] = '\0';
    if (aceFlags == 0) return (char*)"None";
    BOOL first = TRUE;
    if (aceFlags & OBJECT_INHERIT_ACE) {
        strcat_s(flagsBuffer, "OBJECT_INHERIT_ACE");
        first = FALSE;
    }
    if (aceFlags & CONTAINER_INHERIT_ACE) {
        if (!first) strcat_s(flagsBuffer, ", ");
        strcat_s(flagsBuffer, "CONTAINER_INHERIT_ACE");
        first = FALSE;
    }
    if (aceFlags & NO_PROPAGATE_INHERIT_ACE) {
        if (!first) strcat_s(flagsBuffer, ", ");
        strcat_s(flagsBuffer, "NO_PROPAGATE_INHERIT_ACE");
        first = FALSE;
    }
    if (aceFlags & INHERIT_ONLY_ACE) {
        if (!first) strcat_s(flagsBuffer, ", ");
        strcat_s(flagsBuffer, "INHERIT_ONLY_ACE");
        first = FALSE;
    }
    if (aceFlags & INHERITED_ACE) {
        if (!first) strcat_s(flagsBuffer, ", ");
        strcat_s(flagsBuffer, "INHERITED_ACE");
        first = FALSE;
    }
    return flagsBuffer;
}

char* GetInheritanceTypeString(BYTE aceFlags) {
    BYTE inheritFlags = aceFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE |
        NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE);
    if (inheritFlags == 0) return (char*)"None";

    if ((inheritFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) ==
        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) &&
        !(inheritFlags & NO_PROPAGATE_INHERIT_ACE) &&
        !(inheritFlags & INHERIT_ONLY_ACE))
        return (char*)"All";

    if ((inheritFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE)) ==
        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE) &&
        !(inheritFlags & INHERIT_ONLY_ACE))
        return (char*)"Children";

    if ((inheritFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE)) ==
        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE) &&
        !(inheritFlags & NO_PROPAGATE_INHERIT_ACE))
        return (char*)"Descendents";

    if ((inheritFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE)) ==
        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE))
        return (char*)"SelfAndChildren";

    if (inheritFlags == CONTAINER_INHERIT_ACE) return (char*)"Containers";
    if (inheritFlags == OBJECT_INHERIT_ACE) return (char*)"Objects";
    if (inheritFlags == (CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE)) return (char*)"Descendents";
    if (inheritFlags == (CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE)) return (char*)"Children";
    if (inheritFlags == (OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE)) return (char*)"Descendents";
    if (inheritFlags == (OBJECT_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE)) return (char*)"Children";

    return (char*)"None";
}

// ============================================================================
// CHUYỂN ĐỔI ACCESS MASK
// ============================================================================

char* GetAccessMaskString(ACCESS_MASK mask) {
    static char maskBuffer[512];
    maskBuffer[0] = '\0';
    if (mask == 0) return (char*)"None";

    BOOL first = TRUE;
    if (mask & GENERIC_ALL) { strcat_s(maskBuffer, "GenericAll"); first = FALSE; }
    if (mask & GENERIC_WRITE) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "GenericWrite"); first = FALSE; }
    if (mask & GENERIC_READ) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "GenericRead"); first = FALSE; }
    if (mask & GENERIC_EXECUTE) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "GenericExecute"); first = FALSE; }
    if (mask & DELETE_ACCESS) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "Delete"); first = FALSE; }
    if (mask & WRITE_DACL) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "WriteDacl"); first = FALSE; }
    if (mask & WRITE_OWNER) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "WriteOwner"); first = FALSE; }
    if (mask & READ_CONTROL) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "ReadControl"); first = FALSE; }
    if (mask & ADS_RIGHT_DS_CREATE_CHILD) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "CreateChild"); first = FALSE; }
    if (mask & ADS_RIGHT_DS_DELETE_CHILD) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "DeleteChild"); first = FALSE; }
    if (mask & ADS_RIGHT_DS_READ_PROP) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "ReadProperty"); first = FALSE; }
    if (mask & ADS_RIGHT_DS_WRITE_PROP) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "WriteProperty"); first = FALSE; }
    if (mask & ADS_RIGHT_DS_CONTROL_ACCESS) { if (!first) strcat_s(maskBuffer, ","); strcat_s(maskBuffer, "ExtendedRight"); first = FALSE; }

    if (maskBuffer[0] == '\0') {
        sprintf_s(maskBuffer, "0x%08x", mask);
    }
    return maskBuffer;
}

ACCESS_MASK ParseAccessMask(const char* maskStr) {
    if (!maskStr || strlen(maskStr) == 0) return 0;

    if (strncmp(maskStr, "0x", 2) == 0 || strncmp(maskStr, "0X", 2) == 0) {
        ACCESS_MASK mask = 0;
        const char* p = maskStr + 2;
        while (*p) {
            mask <<= 4;
            if (*p >= '0' && *p <= '9') mask |= (*p - '0');
            else if (*p >= 'a' && *p <= 'f') mask |= (*p - 'a' + 10);
            else if (*p >= 'A' && *p <= 'F') mask |= (*p - 'A' + 10);
            p++;
        }
        return mask;
    }

    ACCESS_MASK mask = 0;
    char buffer[512];
    strncpy_s(buffer, maskStr, _TRUNCATE);
    char* p = buffer;
    while (*p) { *p = tolower(*p); p++; }

    if (strstr(buffer, "genericall")) mask |= GENERIC_ALL;
    if (strstr(buffer, "genericwrite")) mask |= GENERIC_WRITE;
    if (strstr(buffer, "genericread")) mask |= GENERIC_READ;
    if (strstr(buffer, "genericexecute")) mask |= GENERIC_EXECUTE;
    if (strstr(buffer, "writedacl")) mask |= WRITE_DACL;
    if (strstr(buffer, "writeowner")) mask |= WRITE_OWNER;
    if (strstr(buffer, "delete")) mask |= DELETE_ACCESS;
    if (strstr(buffer, "readcontrol")) mask |= READ_CONTROL;
    if (strstr(buffer, "createchild")) mask |= ADS_RIGHT_DS_CREATE_CHILD;
    if (strstr(buffer, "deletechild")) mask |= ADS_RIGHT_DS_DELETE_CHILD;
    if (strstr(buffer, "readprop")) mask |= ADS_RIGHT_DS_READ_PROP;
    if (strstr(buffer, "writeprop")) mask |= ADS_RIGHT_DS_WRITE_PROP;
    if (strstr(buffer, "extendedright")) mask |= ADS_RIGHT_DS_CONTROL_ACCESS;
    if (strstr(buffer, "controlaccess")) mask |= ADS_RIGHT_DS_CONTROL_ACCESS;
    if (strstr(buffer, "self")) mask |= ADS_RIGHT_DS_SELF;
    if (strstr(buffer, "deletetree")) mask |= ADS_RIGHT_DS_DELETE_TREE;
    if (strstr(buffer, "listobject")) mask |= ADS_RIGHT_DS_LIST_OBJECT;

    return mask;
}

BYTE ParseAceType(const char* typeStr) {
    if (!typeStr || strlen(typeStr) == 0) return ACCESS_ALLOWED_ACE_TYPE;
    char buffer[32];
    strncpy_s(buffer, typeStr, _TRUNCATE);
    for (char* p = buffer; *p; ++p) *p = tolower(*p);
    if (strstr(buffer, "deny")) return ACCESS_DENIED_ACE_TYPE;
    if (strstr(buffer, "audit")) return SYSTEM_AUDIT_ACE_TYPE;
    return ACCESS_ALLOWED_ACE_TYPE;
}

BYTE ParseAceFlags(const char* flagsStr) {
    if (!flagsStr || strlen(flagsStr) == 0) return 0;
    BYTE flags = 0;
    char buffer[256];
    strncpy_s(buffer, flagsStr, _TRUNCATE);
    for (char* p = buffer; *p; ++p) *p = toupper(*p);

    if (strstr(buffer, "OI")) flags |= OBJECT_INHERIT_ACE;
    if (strstr(buffer, "CI")) flags |= CONTAINER_INHERIT_ACE;
    if (strstr(buffer, "NP")) flags |= NO_PROPAGATE_INHERIT_ACE;
    if (strstr(buffer, "IO")) flags |= INHERIT_ONLY_ACE;
    if (strstr(buffer, "OBJECT_INHERIT")) flags |= OBJECT_INHERIT_ACE;
    if (strstr(buffer, "CONTAINER_INHERIT")) flags |= CONTAINER_INHERIT_ACE;
    if (strstr(buffer, "NO_PROPAGATE")) flags |= NO_PROPAGATE_INHERIT_ACE;
    if (strstr(buffer, "INHERIT_ONLY")) flags |= INHERIT_ONLY_ACE;

    return flags;
}

// ============================================================================
// TIỆN ÍCH SID
// ============================================================================

char* SidToString(PSID sid) {
    if (!sid) return NULL;
    LPSTR sidStr = NULL;
    if (!ConvertSidToStringSidA(sid, &sidStr)) return NULL;
    char* result = (char*)malloc(strlen(sidStr) + 1);
    if (result) strcpy_s(result, strlen(sidStr) + 1, sidStr);
    LocalFree(sidStr);
    return result;
}

PSID StringToSid(const char* sidString) {
    if (!sidString) return NULL;
    PSID pSid = NULL;
    if (!ConvertStringSidToSidA(sidString, &pSid)) return NULL;
    return pSid;
}

char* ResolveSidToName(LDAP* ld, const char* sidString, const char* defaultNC) {
    if (!ld || !sidString || !defaultNC) return NULL;

    PSID pSid = StringToSid(sidString);
    if (!pSid) return NULL;
    DWORD sidLen = GetLengthSid(pSid);
    if (sidLen == 0) {
        LocalFree(pSid);
        return NULL;
    }

    char filter[512];
    int pos = sprintf_s(filter, "(objectSid=");
    BYTE* sidBytes = (BYTE*)pSid;
    for (DWORD i = 0; i < sidLen && pos < sizeof(filter) - 4; i++) {
        pos += sprintf_s(filter + pos, sizeof(filter) - pos, "\\%02x", sidBytes[i]);
    }
    pos += sprintf_s(filter + pos, sizeof(filter) - pos, ")");
    LocalFree(pSid);

    char* attrs[] = { (char*)"sAMAccountName", (char*)"name", (char*)"cn", NULL };
    LDAPMessage* searchResult = NULL;
    char* name = NULL;

    ULONG result = ldap_search_sA(ld, (char*)defaultNC, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &searchResult);
    if (result == LDAP_SUCCESS) {
        LDAPMessage* entry = ldap_first_entry(ld, searchResult);
        if (entry) {
            char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
            if (!values || !values[0]) {
                if (values) ldap_value_freeA(values);
                values = ldap_get_valuesA(ld, entry, (char*)"cn");
            }
            if (!values || !values[0]) {
                if (values) ldap_value_freeA(values);
                values = ldap_get_valuesA(ld, entry, (char*)"name");
            }
            if (values && values[0]) {
                name = (char*)malloc(strlen(values[0]) + 1);
                if (name) strcpy_s(name, strlen(values[0]) + 1, values[0]);
                ldap_value_freeA(values);
            }
        }
        ldap_msgfree(searchResult);
    }

    if (!name) {
        const char* firstComma = strchr(defaultNC, ',');
        if (firstComma) {
            const char* secondComma = strchr(firstComma + 1, ',');
            if (secondComma) {
                const char* forestRoot = firstComma + 1;
                result = ldap_search_sA(ld, (char*)forestRoot, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &searchResult);
                if (result == LDAP_SUCCESS) {
                    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
                    if (entry) {
                        char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
                        if (!values || !values[0]) {
                            if (values) ldap_value_freeA(values);
                            values = ldap_get_valuesA(ld, entry, (char*)"cn");
                        }
                        if (!values || !values[0]) {
                            if (values) ldap_value_freeA(values);
                            values = ldap_get_valuesA(ld, entry, (char*)"name");
                        }
                        if (values && values[0]) {
                            name = (char*)malloc(strlen(values[0]) + 1);
                            if (name) strcpy_s(name, strlen(values[0]) + 1, values[0]);
                            ldap_value_freeA(values);
                        }
                    }
                    ldap_msgfree(searchResult);
                }
            }
        }
    }

    return name;
}

PSID GetObjectSid(LDAP* ld, const char* objectDN) {
    if (!ld || !objectDN) return NULL;

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"objectSid", NULL };
    struct berval** values = NULL;
    PSID pSid = NULL;

    ULONG result = ldap_search_sA(ld, (char*)objectDN, LDAP_SCOPE_BASE, (char*)"(objectClass=*)", attrs, 0, &searchResult);
    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for objectSid (0x%x)\n", result);
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        values = ldap_get_values_len(ld, entry, (char*)"objectSid");
        if (values && values[0]) {
            pSid = (PSID)malloc(values[0]->bv_len);
            if (pSid) memcpy(pSid, values[0]->bv_val, values[0]->bv_len);
            ldap_value_free_len(values);
        }
    }
    ldap_msgfree(searchResult);
    return pSid;
}

// ============================================================================
// TIỆN ÍCH GUID
// ============================================================================

BOOL StringToGuid(const char* guidString, GUID* guid) {
    if (!guidString || !guid) return FALSE;
    RPC_STATUS status = UuidFromStringA((RPC_CSTR)guidString, guid);
    return (status == RPC_S_OK);
}

char* GuidToString(GUID* guid) {
    if (!guid) return NULL;
    RPC_CSTR guidStr = NULL;
    if (UuidToStringA(guid, &guidStr) != RPC_S_OK) return NULL;
    char* result = (char*)malloc(strlen((char*)guidStr) + 1);
    if (result) strcpy_s(result, strlen((char*)guidStr) + 1, (char*)guidStr);
    RpcStringFreeA(&guidStr);
    return result;
}

char* GetGuidFriendlyName(GUID* guid) {
    if (!guid) return NULL;
    char* guidStr = GuidToString(guid);
    if (!guidStr) return NULL;

    // Extended rights
    if (strcmp(guidStr, "00299570-246d-11d0-a768-00aa006e0529") == 0) {
        free(guidStr);
        char* name = (char*)malloc(28);
        if (name) strcpy_s(name, 28, "User-Force-Change-Password");
        return name;
    }
    if (strcmp(guidStr, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(29);
        if (name) strcpy_s(name, 29, "DS-Replication-Get-Changes");
        return name;
    }
    if (strcmp(guidStr, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(33);
        if (name) strcpy_s(name, 33, "DS-Replication-Get-Changes-All");
        return name;
    }
    if (strcmp(guidStr, "89e95b76-444d-4c62-991a-0facbeda640c") == 0) {
        free(guidStr);
        char* name = (char*)malloc(38);
        if (name) strcpy_s(name, 38, "DS-Replication-Get-Changes-Filtered");
        return name;
    }
    if (strcmp(guidStr, "91e647de-d96f-4b70-9557-d63ff4f3ccd8") == 0) {
        free(guidStr);
        char* name = (char*)malloc(20);
        if (name) strcpy_s(name, 20, "Private-Information");
        return name;
    }

    // Object classes
    if (strcmp(guidStr, "bf967aba-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(5);
        if (name) strcpy_s(name, 5, "User");
        return name;
    }
    if (strcmp(guidStr, "bf967a9c-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(6);
        if (name) strcpy_s(name, 6, "Group");
        return name;
    }
    if (strcmp(guidStr, "bf967a86-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(9);
        if (name) strcpy_s(name, 9, "Computer");
        return name;
    }
    if (strcmp(guidStr, "4828cc14-1437-45bc-9b07-ad6f015e5f28") == 0) {
        free(guidStr);
        char* name = (char*)malloc(14);
        if (name) strcpy_s(name, 14, "inetOrgPerson");
        return name;
    }
    if (strcmp(guidStr, "bf967aa5-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(19);
        if (name) strcpy_s(name, 19, "organizationalUnit");
        return name;
    }
    if (strcmp(guidStr, "bf967aa8-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(11);
        if (name) strcpy_s(name, 11, "printQueue");
        return name;
    }
    if (strcmp(guidStr, "bf967ab3-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(7);
        if (name) strcpy_s(name, 7, "volume");
        return name;
    }
    if (strcmp(guidStr, "bf967a0a-0de6-11d0-a285-00aa003049e2") == 0) {
        free(guidStr);
        char* name = (char*)malloc(11);
        if (name) strcpy_s(name, 11, "domainDNS");
        return name;
    }
    if (strcmp(guidStr, "19195a5a-6da0-11d0-afd3-00c04fd930c9") == 0) {
        free(guidStr);
        char* name = (char*)malloc(8);
        if (name) strcpy_s(name, 8, "contact");
        return name;
    }

    return guidStr;
}

// ============================================================================
// HIỂN THỊ THÔNG TIN
// ============================================================================

void PrintSecurityDescriptorInfo(PSD_INFO sdInfo, const char* objectDN, const char* objectSid) {
    if (!sdInfo) return;

    printf("\n[+] Security Descriptor Information:\n");
    printf("=====================================\n");

    if (sdInfo->OwnerSid) {
        printf("[*] Owner: %s\n", sdInfo->OwnerSid);
        if (sdInfo->OwnerName) printf("    Name: %s\n", sdInfo->OwnerName);
    }
    if (sdInfo->GroupSid) {
        printf("[*] Group: %s\n", sdInfo->GroupSid);
        if (sdInfo->GroupName) printf("    Name: %s\n", sdInfo->GroupName);
    }

    printf("[*] Control Flags: 0x%04x\n", sdInfo->ControlFlags);
    if (sdInfo->ControlFlags & SE_DACL_PROTECTED)
        printf("    - DACL is protected (inheritance blocked)\n");
    if (sdInfo->ControlFlags & SE_SACL_PROTECTED)
        printf("    - SACL is protected\n");

    printf("\n[*] DACL (Discretionary Access Control List):\n");
    if (!sdInfo->HasDacl) {
        printf("    No DACL present (NULL DACL - everyone has full access!)\n");
    }
    else if (sdInfo->DaclAceCount == 0) {
        printf("    Empty DACL (no one has access)\n");
    }
    else {
        printf("    %d ACE(s):\n", sdInfo->DaclAceCount);
        for (DWORD i = 0; i < sdInfo->DaclAceCount; i++) {
            PrintAceInfo(&sdInfo->DaclAces[i], i, objectDN, objectSid);
        }
    }

    if (sdInfo->HasSacl && sdInfo->SaclAceCount > 0) {
        printf("\n[*] SACL (System Access Control List):\n");
        printf("    %d ACE(s):\n", sdInfo->SaclAceCount);
        for (DWORD i = 0; i < sdInfo->SaclAceCount; i++) {
            PrintAceInfo(&sdInfo->SaclAces[i], i, objectDN, objectSid);
        }
    }
    printf("=====================================\n");
}

void PrintAceInfo(PPARSED_ACE_INFO aceInfo, int index, const char* objectDN, const char* objectSid) {
    if (!aceInfo) return;

    printf("\n    ACE #%d:\n", index);
    if (objectDN)    printf("      ObjectDN                : %s\n", objectDN);
    if (objectSid)   printf("      ObjectSID               : %s\n", objectSid);

    const char* typeStr = GetAceTypeString(aceInfo->AceType);
    if (aceInfo->IsObjectAce) {
        printf("      ACEType                 : %s_OBJECT_ACE\n", typeStr);
    }
    else {
        printf("      ACEType                 : %s_ACE\n", typeStr);
    }

    printf("      ACEFlags                : %s\n", GetAceFlagsString(aceInfo->AceFlags));
    printf("      ActiveDirectoryRights   : %s\n", GetAccessMaskString(aceInfo->Mask));
    printf("      AccessMask              : %s\n", GetAccessMaskString(aceInfo->Mask));

    if (aceInfo->IsObjectAce) {
        if (aceInfo->HasObjectType && aceInfo->HasInheritedObjectType)
            printf("      ObjectAceFlags          : ACE_OBJECT_TYPE_PRESENT, ACE_INHERITED_OBJECT_TYPE_PRESENT\n");
        else if (aceInfo->HasObjectType)
            printf("      ObjectAceFlags          : ACE_OBJECT_TYPE_PRESENT\n");
        else if (aceInfo->HasInheritedObjectType)
            printf("      ObjectAceFlags          : ACE_INHERITED_OBJECT_TYPE_PRESENT\n");

        if (aceInfo->HasObjectType) {
            char* guidName = GetGuidFriendlyName(&aceInfo->ObjectType);
            if (guidName) {
                printf("      ObjectAceType           : %s\n", guidName);
                free(guidName);
            }
        }
        if (aceInfo->HasInheritedObjectType) {
            char* inheritName = GetGuidFriendlyName(&aceInfo->InheritedObjectType);
            if (inheritName) {
                printf("      InheritedObjectType     : %s\n", inheritName);
                free(inheritName);
            }
        }
    }

    printf("      InheritanceType         : %s\n", GetInheritanceTypeString(aceInfo->AceFlags));

    if (aceInfo->TrusteeName)
        printf("      SecurityIdentifier      : %s\n", aceInfo->TrusteeName);
    else if (aceInfo->TrusteeSid)
        printf("      SecurityIdentifier      : %s\n", aceInfo->TrusteeSid);
}

// ============================================================================
// SỬA ĐỔI ACL - SỬ DỤNG AddAce VỚI 4 THAM SỐ (đúng cú pháp)
// ============================================================================

PACL CreateNewDaclWithAce(PACL oldDacl, PSID trusteeSid, ACCESS_MASK accessMask,
    BYTE aceType, BYTE aceFlags, GUID* objectTypeGuid, GUID* inheritedObjectTypeGuid) {
    if (!trusteeSid || !IsValidSid(trusteeSid)) {
        fprintf(stderr, "[-] Invalid trustee SID\n");
        return NULL;
    }

    DWORD oldAceCount = 0, oldAclSize = 0;
    if (oldDacl) {
        ACL_SIZE_INFORMATION aclSizeInfo;
        if (!GetAclInformation(oldDacl, &aclSizeInfo, sizeof(aclSizeInfo), AclSizeInformation)) {
            fprintf(stderr, "[-] Failed to get ACL information\n");
            return NULL;
        }
        oldAceCount = aclSizeInfo.AceCount;
        oldAclSize = aclSizeInfo.AclBytesInUse;
        printf("[*] Old DACL: %d ACEs, %d bytes used\n", oldAceCount, oldAclSize);
    }

    BOOL isObjectAce = (objectTypeGuid != NULL || inheritedObjectTypeGuid != NULL);
    DWORD sidLength = GetLengthSid(trusteeSid);
    DWORD newAceSize = 0;
    if (isObjectAce) {
        newAceSize = sizeof(ACE_HEADER) + sizeof(ACCESS_MASK) + sizeof(DWORD);
        if (objectTypeGuid) newAceSize += sizeof(GUID);
        if (inheritedObjectTypeGuid) newAceSize += sizeof(GUID);
        newAceSize += sidLength;
    }
    else {
        newAceSize = sizeof(ACE_HEADER) + sizeof(ACCESS_MASK) + sidLength;
    }

    DWORD newAclSize = oldAclSize + newAceSize + 256;
    PACL newDacl = (PACL)malloc(newAclSize);
    if (!newDacl) {
        fprintf(stderr, "[-] Failed to allocate memory for new DACL\n");
        return NULL;
    }

    DWORD aclRevision = ACL_REVISION;
    if (oldDacl && oldAceCount > 0) {
        for (DWORD i = 0; i < oldAceCount; i++) {
            PACE_HEADER pAce = NULL;
            if (GetAce(oldDacl, i, (LPVOID*)&pAce)) {
                if (pAce->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                    pAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
                    pAce->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE) {
                    aclRevision = ACL_REVISION_DS;
                    break;
                }
            }
        }
    }
    if (isObjectAce && aclRevision == ACL_REVISION) aclRevision = ACL_REVISION_DS;

    if (!InitializeAcl(newDacl, newAclSize, aclRevision)) {
        fprintf(stderr, "[-] Failed to initialize new DACL\n");
        free(newDacl);
        return NULL;
    }

    BOOL aceAdded = FALSE;
    if (isObjectAce) {
        BYTE* aceBuffer = (BYTE*)malloc(newAceSize);
        if (!aceBuffer) {
            fprintf(stderr, "[-] Failed to allocate ACE buffer\n");
            free(newDacl);
            return NULL;
        }
        PACE_HEADER pAceHeader = (PACE_HEADER)aceBuffer;
        pAceHeader->AceType = aceType;
        pAceHeader->AceFlags = aceFlags;
        pAceHeader->AceSize = (WORD)newAceSize;

        ACCESS_MASK* pMask = (ACCESS_MASK*)(aceBuffer + sizeof(ACE_HEADER));
        *pMask = accessMask;

        DWORD* pFlags = (DWORD*)(aceBuffer + sizeof(ACE_HEADER) + sizeof(ACCESS_MASK));
        *pFlags = 0;
        if (objectTypeGuid) *pFlags |= ACE_OBJECT_TYPE_PRESENT;
        if (inheritedObjectTypeGuid) *pFlags |= ACE_INHERITED_OBJECT_TYPE_PRESENT;

        BYTE* pCurrent = aceBuffer + sizeof(ACE_HEADER) + sizeof(ACCESS_MASK) + sizeof(DWORD);
        if (objectTypeGuid) {
            memcpy(pCurrent, objectTypeGuid, sizeof(GUID));
            pCurrent += sizeof(GUID);
        }
        if (inheritedObjectTypeGuid) {
            memcpy(pCurrent, inheritedObjectTypeGuid, sizeof(GUID));
            pCurrent += sizeof(GUID);
        }
        memcpy(pCurrent, trusteeSid, sidLength);

        // AddAce: pAcl, dwAceRevision, dwStartingAceIndex, pAceList, nAceListLength
        aceAdded = AddAce(newDacl, aclRevision, MAXDWORD, aceBuffer, newAceSize);
        free(aceBuffer);
    }
    else {
        if (aceType == ACCESS_ALLOWED_ACE_TYPE)
            aceAdded = AddAccessAllowedAceEx(newDacl, aclRevision, aceFlags, accessMask, trusteeSid);
        else if (aceType == ACCESS_DENIED_ACE_TYPE)
            aceAdded = AddAccessDeniedAceEx(newDacl, aclRevision, aceFlags, accessMask, trusteeSid);
    }

    if (!aceAdded) {
        fprintf(stderr, "[-] Failed to add ACE\n");
        free(newDacl);
        return NULL;
    }

    // Sao chép các ACE cũ
    if (oldDacl && oldAceCount > 0) {
        for (DWORD i = 0; i < oldAceCount; i++) {
            PACE_HEADER pAce = NULL;
            if (GetAce(oldDacl, i, (LPVOID*)&pAce)) {
                // AddAce với 5 tham số
                if (!AddAce(newDacl, aclRevision, MAXDWORD, pAce, pAce->AceSize)) {
                    fprintf(stderr, "[-] Failed to copy ACE #%d\n", i);
                }
            }
        }
    }

    ACL_SIZE_INFORMATION finalAclInfo;
    if (GetAclInformation(newDacl, &finalAclInfo, sizeof(finalAclInfo), AclSizeInformation)) {
        printf("[+] Successfully created new DACL with %d ACE(s)\n", finalAclInfo.AceCount);
    }
    return newDacl;
}

PACL CreateNewDaclWithoutAces(PACL oldDacl, DWORD* aceIndicesToRemove, DWORD removeCount) {
    if (!oldDacl || !aceIndicesToRemove || removeCount == 0) {
        fprintf(stderr, "[-] Invalid parameters\n");
        return NULL;
    }

    ACL_SIZE_INFORMATION aclSizeInfo;
    if (!GetAclInformation(oldDacl, &aclSizeInfo, sizeof(aclSizeInfo), AclSizeInformation)) {
        fprintf(stderr, "[-] Failed to get ACL information\n");
        return NULL;
    }

    for (DWORD i = 0; i < removeCount; i++) {
        if (aceIndicesToRemove[i] >= aclSizeInfo.AceCount) {
            fprintf(stderr, "[-] ACE index %d out of range\n", aceIndicesToRemove[i]);
            return NULL;
        }
    }

    DWORD totalRemoveSize = 0;
    for (DWORD i = 0; i < removeCount; i++) {
        PACE_HEADER pAce = NULL;
        if (GetAce(oldDacl, aceIndicesToRemove[i], (LPVOID*)&pAce)) {
            totalRemoveSize += pAce->AceSize;
        }
    }

    DWORD newAclSize = aclSizeInfo.AclBytesInUse - totalRemoveSize + sizeof(ACL) + 256;
    PACL newDacl = (PACL)malloc(newAclSize);
    if (!newDacl) {
        fprintf(stderr, "[-] Failed to allocate memory\n");
        return NULL;
    }

    DWORD aclRevision = ACL_REVISION;
    for (DWORD i = 0; i < aclSizeInfo.AceCount; i++) {
        PACE_HEADER pAce = NULL;
        if (GetAce(oldDacl, i, (LPVOID*)&pAce)) {
            if (pAce->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                pAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
                pAce->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE) {
                aclRevision = ACL_REVISION_DS;
                break;
            }
        }
    }

    if (!InitializeAcl(newDacl, newAclSize, aclRevision)) {
        fprintf(stderr, "[-] Failed to initialize new DACL\n");
        free(newDacl);
        return NULL;
    }

    for (DWORD i = 0; i < aclSizeInfo.AceCount; i++) {
        BOOL shouldRemove = FALSE;
        for (DWORD j = 0; j < removeCount; j++) {
            if (aceIndicesToRemove[j] == i) { shouldRemove = TRUE; break; }
        }
        if (shouldRemove) continue;

        PACE_HEADER pAce = NULL;
        if (GetAce(oldDacl, i, (LPVOID*)&pAce)) {
            // AddAce với 5 tham số
            if (!AddAce(newDacl, aclRevision, MAXDWORD, pAce, pAce->AceSize)) {
                fprintf(stderr, "[-] Failed to copy ACE #%d\n", i);
                free(newDacl);
                return NULL;
            }
        }
    }

    printf("[+] Removed %d ACE(s)\n", removeCount);
    return newDacl;
}

BERVAL* ConvertSecurityDescriptorToBerval(PSECURITY_DESCRIPTOR pSD) {
    if (!pSD) return NULL;
    DWORD sdSize = 0;
    if (!MakeSelfRelativeSD(pSD, NULL, &sdSize) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        fprintf(stderr, "[-] Failed to get SD size\n");
        return NULL;
    }
    BYTE* selfRelativeSD = (BYTE*)malloc(sdSize);
    if (!selfRelativeSD) return NULL;
    if (!MakeSelfRelativeSD(pSD, (PSECURITY_DESCRIPTOR)selfRelativeSD, &sdSize)) {
        fprintf(stderr, "[-] Failed to make self-relative SD\n");
        free(selfRelativeSD);
        return NULL;
    }
    BERVAL* berval = (BERVAL*)malloc(sizeof(BERVAL));
    if (!berval) {
        free(selfRelativeSD);
        return NULL;
    }
    berval->bv_len = sdSize;
    berval->bv_val = (char*)selfRelativeSD;
    return berval;
}

PSECURITY_DESCRIPTOR ConvertBervalToSecurityDescriptor(BERVAL* sdBerval) {
    if (!sdBerval || !sdBerval->bv_val) return NULL;
    PSECURITY_DESCRIPTOR pSelfRel = (PSECURITY_DESCRIPTOR)sdBerval->bv_val;

    DWORD absSDSize = 0, daclSize = 0, saclSize = 0, ownerSize = 0, groupSize = 0;
    if (!MakeAbsoluteSD(pSelfRel, NULL, &absSDSize, NULL, &daclSize, NULL, &saclSize,
        NULL, &ownerSize, NULL, &groupSize) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        fprintf(stderr, "[-] Failed to get absolute SD sizes\n");
        return NULL;
    }

    PSECURITY_DESCRIPTOR pAbs = (PSECURITY_DESCRIPTOR)malloc(absSDSize);
    PACL pDacl = (PACL)malloc(daclSize);
    PACL pSacl = (PACL)malloc(saclSize);
    PSID pOwner = (PSID)malloc(ownerSize);
    PSID pGroup = (PSID)malloc(groupSize);
    if (!pAbs || !pDacl || !pSacl || !pOwner || !pGroup) {
        free(pAbs); free(pDacl); free(pSacl); free(pOwner); free(pGroup);
        return NULL;
    }

    if (!MakeAbsoluteSD(pSelfRel, pAbs, &absSDSize, pDacl, &daclSize, pSacl, &saclSize,
        pOwner, &ownerSize, pGroup, &groupSize)) {
        fprintf(stderr, "[-] Failed to convert to absolute SD\n");
        free(pAbs); free(pDacl); free(pSacl); free(pOwner); free(pGroup);
        return NULL;
    }
    return pAbs;
}