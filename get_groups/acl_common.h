#ifndef ACL_COMMON_H
#define ACL_COMMON_H

// Ép buộc dùng ANSI
#undef UNICODE
#undef _UNICODE
#define _MBCS

#define SECURITY_WIN32
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <winldap.h>
#include <aclapi.h>
#include <sddl.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ============================================================================
// CÁC HẰNG SỐ CẦN THIẾT (nếu SDK thiếu)
// ============================================================================

// ACL Revision
#ifndef ACL_REVISION
#define ACL_REVISION                    0x02
#endif
#ifndef ACL_REVISION_DS
#define ACL_REVISION_DS                 0x04
#endif

// Access Mask - Standard Rights
#ifndef DELETE_ACCESS
#define DELETE_ACCESS                   0x00010000
#endif
#ifndef READ_CONTROL
#define READ_CONTROL                    0x00020000
#endif
#ifndef WRITE_DACL
#define WRITE_DACL                      0x00040000
#endif
#ifndef WRITE_OWNER
#define WRITE_OWNER                     0x00080000
#endif
#ifndef SYNCHRONIZE
#define SYNCHRONIZE                     0x00100000
#endif

// Access Mask - Generic Rights
#ifndef GENERIC_READ
#define GENERIC_READ                    0x80000000
#endif
#ifndef GENERIC_WRITE
#define GENERIC_WRITE                   0x40000000
#endif
#ifndef GENERIC_EXECUTE
#define GENERIC_EXECUTE                 0x20000000
#endif
#ifndef GENERIC_ALL
#define GENERIC_ALL                     0x10000000
#endif

// Access Mask - DS Specific Rights
#ifndef ADS_RIGHT_DS_CREATE_CHILD
#define ADS_RIGHT_DS_CREATE_CHILD       0x00000001
#define ADS_RIGHT_DS_DELETE_CHILD       0x00000002
#define ADS_RIGHT_ACTRL_DS_LIST         0x00000004
#define ADS_RIGHT_DS_SELF               0x00000008
#define ADS_RIGHT_DS_READ_PROP          0x00000010
#define ADS_RIGHT_DS_WRITE_PROP         0x00000020
#define ADS_RIGHT_DS_DELETE_TREE        0x00000040
#define ADS_RIGHT_DS_LIST_OBJECT        0x00000080
#define ADS_RIGHT_DS_CONTROL_ACCESS     0x00000100
#endif

// Object ACE Flags
#ifndef ACE_OBJECT_TYPE_PRESENT
#define ACE_OBJECT_TYPE_PRESENT         0x00000001
#define ACE_INHERITED_OBJECT_TYPE_PRESENT 0x00000002
#endif

// ============================================================================
// CẤU TRÚC DỮ LIỆU (KHÔNG redefine các struct đã có trong windows.h)
// ============================================================================

// Sử dụng các định nghĩa có sẵn từ windows.h: ACE_HEADER, ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_OBJECT_ACE
// KHÔNG định nghĩa lại chúng

// Thông tin ACE đã phân tích
typedef struct _PARSED_ACE_INFO {
    BYTE AceType;
    BYTE AceFlags;
    ACCESS_MASK Mask;
    char* TrusteeSid;          // chuỗi SID
    char* TrusteeName;         // tên đã giải (nếu có)
    BOOL IsObjectAce;
    GUID ObjectType;           // có hiệu lực nếu IsObjectAce && HasObjectType
    GUID InheritedObjectType;  // có hiệu lực nếu IsObjectAce && HasInheritedObjectType
    BOOL HasObjectType;
    BOOL HasInheritedObjectType;
} PARSED_ACE_INFO, * PPARSED_ACE_INFO;

// Thông tin Security Descriptor
typedef struct _SD_INFO {
    char* OwnerSid;
    char* OwnerName;
    char* GroupSid;
    char* GroupName;
    DWORD ControlFlags;
    BOOL HasDacl;
    BOOL HasSacl;
    DWORD DaclAceCount;
    DWORD SaclAceCount;
    PARSED_ACE_INFO* DaclAces;
    PARSED_ACE_INFO* SaclAces;
} SD_INFO, * PSD_INFO;

// ============================================================================
// KHAI BÁO HÀM
// ============================================================================

#ifdef __cplusplus
extern "C" {
#endif

    // Hàm tiện ích
    BOOL IsDCSyncKeyword(const char* str);

    // Đọc/ghi Security Descriptor qua LDAP
    BERVAL* ReadSecurityDescriptor(LDAP* ld, const char* objectDN);
    BOOL WriteSecurityDescriptor(LDAP* ld, const char* objectDN, BERVAL* sdBerval);

    // Phân tích Security Descriptor
    PSD_INFO ParseSecurityDescriptor(BYTE* sdBuffer, DWORD sdLength);
    void FreeSecurityDescriptorInfo(PSD_INFO sdInfo);

    // Phân tích ACE
    BOOL ParseAce(PACE_HEADER aceHeader, PPARSED_ACE_INFO parsedAce);
    char* GetAceTypeString(BYTE aceType);
    char* GetAceFlagsString(BYTE aceFlags);
    char* GetAccessMaskString(ACCESS_MASK mask);
    ACCESS_MASK ParseAccessMask(const char* maskStr);
    BYTE ParseAceType(const char* typeStr);
    BYTE ParseAceFlags(const char* flagsStr);
    char* GetInheritanceTypeString(BYTE aceFlags);

    // Tiện ích SID
    char* SidToString(PSID sid);
    PSID StringToSid(const char* sidString);
    char* ResolveSidToName(LDAP* ld, const char* sidString, const char* defaultNC);
    PSID GetSidFromAce(PACE_HEADER aceHeader);
    PSID GetObjectSid(LDAP* ld, const char* objectDN);

    // Tiện ích GUID
    BOOL StringToGuid(const char* guidString, GUID* guid);
    char* GuidToString(GUID* guid);
    char* GetGuidFriendlyName(GUID* guid);

    // Hiển thị thông tin
    void PrintSecurityDescriptorInfo(PSD_INFO sdInfo, const char* objectDN, const char* objectSid);
    void PrintAceInfo(PPARSED_ACE_INFO aceInfo, int index, const char* objectDN, const char* objectSid);

    // Sửa đổi ACL
    PACL CreateNewDaclWithAce(PACL oldDacl, PSID trusteeSid, ACCESS_MASK accessMask,
        BYTE aceType, BYTE aceFlags, GUID* objectTypeGuid, GUID* inheritedObjectTypeGuid);
    PACL CreateNewDaclWithoutAces(PACL oldDacl, DWORD* aceIndicesToRemove, DWORD removeCount);
    BERVAL* ConvertSecurityDescriptorToBerval(PSECURITY_DESCRIPTOR pSD);
    PSECURITY_DESCRIPTOR ConvertBervalToSecurityDescriptor(BERVAL* sdBerval);

    // Hàm BuildSDFlagsControl được định nghĩa trong ldap_common
    LDAPControlA* BuildSDFlagsControl(DWORD sdFlags, char* buffer, struct berval* bervalStorage);

    // Thêm vào cuối file acl_common.h, trước #endif
    BOOL IsValidSecurityDescriptor(PSECURITY_DESCRIPTOR pSD);

#ifdef __cplusplus
}
#endif

#endif // ACL_COMMON_H