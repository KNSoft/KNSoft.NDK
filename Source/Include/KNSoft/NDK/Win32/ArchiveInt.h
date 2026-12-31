/*-
 * Copyright (c) 2003-2010 Tim Kientzle
 * Copyright (c) 2016 Martin Matuska
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* Windows archiveint.dll, based on libarchive 3.8.9 (archive.h and archive_entry.h). */

#pragma once

#include "../NT/MinDef.h"

#if (NTDDI_VERSION >= NTDDI_WIN10_RS4) && (NT_VERSION_MIN >= NT_VERSION_WIN10_RS4)

#include <fileapi.h>

EXTERN_C_START

struct archive;
struct archive_entry;
struct archive_acl;
struct archive_entry_linkresolver;
struct _iobuf;
struct stat;

#define ARCHIVE_EOF 1
#define ARCHIVE_OK 0
#define ARCHIVE_RETRY (-10)
#define ARCHIVE_WARN (-20)
#define ARCHIVE_FAILED (-25)
#define ARCHIVE_FATAL (-30)

#define ARCHIVE_FILTER_NONE 0
#define ARCHIVE_FILTER_GZIP 1
#define ARCHIVE_FILTER_BZIP2 2
#define ARCHIVE_FILTER_COMPRESS 3
#define ARCHIVE_FILTER_PROGRAM 4
#define ARCHIVE_FILTER_LZMA 5
#define ARCHIVE_FILTER_XZ 6
#define ARCHIVE_FILTER_UU 7
#define ARCHIVE_FILTER_RPM 8
#define ARCHIVE_FILTER_LZIP 9
#define ARCHIVE_FILTER_LRZIP 10
#define ARCHIVE_FILTER_LZOP 11
#define ARCHIVE_FILTER_GRZIP 12
#define ARCHIVE_FILTER_LZ4 13

#define ARCHIVE_COMPRESSION_NONE ARCHIVE_FILTER_NONE
#define ARCHIVE_COMPRESSION_GZIP ARCHIVE_FILTER_GZIP
#define ARCHIVE_COMPRESSION_BZIP2 ARCHIVE_FILTER_BZIP2
#define ARCHIVE_COMPRESSION_COMPRESS ARCHIVE_FILTER_COMPRESS
#define ARCHIVE_COMPRESSION_PROGRAM ARCHIVE_FILTER_PROGRAM
#define ARCHIVE_COMPRESSION_LZMA ARCHIVE_FILTER_LZMA
#define ARCHIVE_COMPRESSION_XZ ARCHIVE_FILTER_XZ
#define ARCHIVE_COMPRESSION_UU ARCHIVE_FILTER_UU
#define ARCHIVE_COMPRESSION_RPM ARCHIVE_FILTER_RPM
#define ARCHIVE_COMPRESSION_LZIP ARCHIVE_FILTER_LZIP
#define ARCHIVE_COMPRESSION_LRZIP ARCHIVE_FILTER_LRZIP

#define ARCHIVE_FORMAT_BASE_MASK 0xff0000
#define ARCHIVE_FORMAT_CPIO 0x10000
#define ARCHIVE_FORMAT_CPIO_POSIX (ARCHIVE_FORMAT_CPIO | 1)
#define ARCHIVE_FORMAT_CPIO_BIN_LE (ARCHIVE_FORMAT_CPIO | 2)
#define ARCHIVE_FORMAT_CPIO_BIN_BE (ARCHIVE_FORMAT_CPIO | 3)
#define ARCHIVE_FORMAT_CPIO_SVR4_NOCRC (ARCHIVE_FORMAT_CPIO | 4)
#define ARCHIVE_FORMAT_CPIO_SVR4_CRC (ARCHIVE_FORMAT_CPIO | 5)
#define ARCHIVE_FORMAT_CPIO_AFIO_LARGE (ARCHIVE_FORMAT_CPIO | 6)
#define ARCHIVE_FORMAT_SHAR 0x20000
#define ARCHIVE_FORMAT_SHAR_BASE (ARCHIVE_FORMAT_SHAR | 1)
#define ARCHIVE_FORMAT_SHAR_DUMP (ARCHIVE_FORMAT_SHAR | 2)
#define ARCHIVE_FORMAT_TAR 0x30000
#define ARCHIVE_FORMAT_TAR_USTAR (ARCHIVE_FORMAT_TAR | 1)
#define ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE (ARCHIVE_FORMAT_TAR | 2)
#define ARCHIVE_FORMAT_TAR_PAX_RESTRICTED (ARCHIVE_FORMAT_TAR | 3)
#define ARCHIVE_FORMAT_TAR_GNUTAR (ARCHIVE_FORMAT_TAR | 4)
#define ARCHIVE_FORMAT_ISO9660 0x40000
#define ARCHIVE_FORMAT_ISO9660_ROCKRIDGE (ARCHIVE_FORMAT_ISO9660 | 1)
#define ARCHIVE_FORMAT_ZIP 0x50000
#define ARCHIVE_FORMAT_EMPTY 0x60000
#define ARCHIVE_FORMAT_AR 0x70000
#define ARCHIVE_FORMAT_AR_GNU (ARCHIVE_FORMAT_AR | 1)
#define ARCHIVE_FORMAT_AR_BSD (ARCHIVE_FORMAT_AR | 2)
#define ARCHIVE_FORMAT_MTREE 0x80000
#define ARCHIVE_FORMAT_RAW 0x90000
#define ARCHIVE_FORMAT_XAR 0xA0000
#define ARCHIVE_FORMAT_LHA 0xB0000
#define ARCHIVE_FORMAT_CAB 0xC0000
#define ARCHIVE_FORMAT_RAR 0xD0000
#define ARCHIVE_FORMAT_7ZIP 0xE0000
#define ARCHIVE_FORMAT_WARC 0xF0000

#define ARCHIVE_READ_FORMAT_CAPS_NONE (0)
#define ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA (1<<0)
#define ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA (1<<1)
#define ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED -2
#define ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW -1

#define ARCHIVE_EXTRACT_OWNER (0x0001)
#define ARCHIVE_EXTRACT_PERM (0x0002)
#define ARCHIVE_EXTRACT_TIME (0x0004)
#define ARCHIVE_EXTRACT_NO_OVERWRITE (0x0008)
#define ARCHIVE_EXTRACT_UNLINK (0x0010)
#define ARCHIVE_EXTRACT_ACL (0x0020)
#define ARCHIVE_EXTRACT_FFLAGS (0x0040)
#define ARCHIVE_EXTRACT_XATTR (0x0080)
#define ARCHIVE_EXTRACT_SECURE_SYMLINKS (0x0100)
#define ARCHIVE_EXTRACT_SECURE_NODOTDOT (0x0200)
#define ARCHIVE_EXTRACT_NO_AUTODIR (0x0400)
#define ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER (0x0800)
#define ARCHIVE_EXTRACT_SPARSE (0x1000)
#define ARCHIVE_EXTRACT_MAC_METADATA (0x2000)
#define ARCHIVE_EXTRACT_NO_HFS_COMPRESSION (0x4000)
#define ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED (0x8000)
#define ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS (0x10000)
#define ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS (0x20000)

#define ARCHIVE_READDISK_RESTORE_ATIME (0x0001)
#define ARCHIVE_READDISK_HONOR_NODUMP (0x0002)
#define ARCHIVE_READDISK_MAC_COPYFILE (0x0004)
#define ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS (0x0008)
#define ARCHIVE_READDISK_NO_XATTR (0x0010)
#define ARCHIVE_READDISK_NO_ACL (0x0020)
#define ARCHIVE_READDISK_NO_FFLAGS (0x0040)

#define ARCHIVE_MATCH_MTIME (0x0100)
#define ARCHIVE_MATCH_CTIME (0x0200)
#define ARCHIVE_MATCH_NEWER (0x0001)
#define ARCHIVE_MATCH_OLDER (0x0002)
#define ARCHIVE_MATCH_EQUAL (0x0010)

#define AE_IFMT ((USHORT)0170000)
#define AE_IFREG ((USHORT)0100000)
#define AE_IFLNK ((USHORT)0120000)
#define AE_IFSOCK ((USHORT)0140000)
#define AE_IFCHR ((USHORT)0020000)
#define AE_IFBLK ((USHORT)0060000)
#define AE_IFDIR ((USHORT)0040000)
#define AE_IFIFO ((USHORT)0010000)

#define ARCHIVE_ENTRY_ACL_EXECUTE 0x00000001
#define ARCHIVE_ENTRY_ACL_WRITE 0x00000002
#define ARCHIVE_ENTRY_ACL_READ 0x00000004
#define ARCHIVE_ENTRY_ACL_READ_DATA 0x00000008
#define ARCHIVE_ENTRY_ACL_LIST_DIRECTORY 0x00000008
#define ARCHIVE_ENTRY_ACL_WRITE_DATA 0x00000010
#define ARCHIVE_ENTRY_ACL_ADD_FILE 0x00000010
#define ARCHIVE_ENTRY_ACL_APPEND_DATA 0x00000020
#define ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY 0x00000020
#define ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS 0x00000040
#define ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS 0x00000080
#define ARCHIVE_ENTRY_ACL_DELETE_CHILD 0x00000100
#define ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES 0x00000200
#define ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES 0x00000400
#define ARCHIVE_ENTRY_ACL_DELETE 0x00000800
#define ARCHIVE_ENTRY_ACL_READ_ACL 0x00001000
#define ARCHIVE_ENTRY_ACL_WRITE_ACL 0x00002000
#define ARCHIVE_ENTRY_ACL_WRITE_OWNER 0x00004000
#define ARCHIVE_ENTRY_ACL_SYNCHRONIZE 0x00008000
#define ARCHIVE_ENTRY_ACL_PERMS_POSIX1E (ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_READ)
#define ARCHIVE_ENTRY_ACL_PERMS_NFS4 \
    (ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_LIST_DIRECTORY | \
     ARCHIVE_ENTRY_ACL_WRITE_DATA | ARCHIVE_ENTRY_ACL_ADD_FILE | ARCHIVE_ENTRY_ACL_APPEND_DATA | \
     ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS | ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS | \
     ARCHIVE_ENTRY_ACL_DELETE_CHILD | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES | ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES | \
     ARCHIVE_ENTRY_ACL_DELETE | ARCHIVE_ENTRY_ACL_READ_ACL | ARCHIVE_ENTRY_ACL_WRITE_ACL | \
     ARCHIVE_ENTRY_ACL_WRITE_OWNER | ARCHIVE_ENTRY_ACL_SYNCHRONIZE)
#define ARCHIVE_ENTRY_ACL_ENTRY_INHERITED 0x01000000
#define ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT 0x02000000
#define ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT 0x04000000
#define ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT 0x08000000
#define ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY 0x10000000
#define ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS 0x20000000
#define ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS 0x40000000
#define ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4 \
    (ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT | ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT | \
     ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT | ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY | \
     ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS | ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS | \
     ARCHIVE_ENTRY_ACL_ENTRY_INHERITED)
#define ARCHIVE_ENTRY_ACL_TYPE_ACCESS 0x00000100
#define ARCHIVE_ENTRY_ACL_TYPE_DEFAULT 0x00000200
#define ARCHIVE_ENTRY_ACL_TYPE_ALLOW 0x00000400
#define ARCHIVE_ENTRY_ACL_TYPE_DENY 0x00000800
#define ARCHIVE_ENTRY_ACL_TYPE_AUDIT 0x00001000
#define ARCHIVE_ENTRY_ACL_TYPE_ALARM 0x00002000
#define ARCHIVE_ENTRY_ACL_TYPE_POSIX1E (ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
#define ARCHIVE_ENTRY_ACL_TYPE_NFS4 \
    (ARCHIVE_ENTRY_ACL_TYPE_ALLOW | ARCHIVE_ENTRY_ACL_TYPE_DENY | ARCHIVE_ENTRY_ACL_TYPE_AUDIT | \
     ARCHIVE_ENTRY_ACL_TYPE_ALARM)
#define ARCHIVE_ENTRY_ACL_USER 10001
#define ARCHIVE_ENTRY_ACL_USER_OBJ 10002
#define ARCHIVE_ENTRY_ACL_GROUP 10003
#define ARCHIVE_ENTRY_ACL_GROUP_OBJ 10004
#define ARCHIVE_ENTRY_ACL_MASK 10005
#define ARCHIVE_ENTRY_ACL_OTHER 10006
#define ARCHIVE_ENTRY_ACL_EVERYONE 10107
#define ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID 0x00000001
#define ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT 0x00000002
#define ARCHIVE_ENTRY_ACL_STYLE_SOLARIS 0x00000004
#define ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA 0x00000008
#define ARCHIVE_ENTRY_ACL_STYLE_COMPACT 0x00000010

/* Callbacks */

typedef
SSIZE_T
CALLBACK
archive_read_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _Outptr_ LPCVOID* Buffer);

typedef
LONGLONG
CALLBACK
archive_skip_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ LONGLONG Request);

typedef
LONGLONG
CALLBACK
archive_seek_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ LONGLONG Offset,
    _In_ INT Whence);

typedef
SSIZE_T
CALLBACK
archive_write_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_reads_bytes_(Size) LPCVOID Buffer,
    _In_ SIZE_T Size);

typedef
INT
CALLBACK
archive_open_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

typedef
INT
CALLBACK
archive_close_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

typedef
INT
CALLBACK
archive_free_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

typedef
INT
CALLBACK
archive_switch_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID OldClientData,
    _In_opt_ PVOID NewClientData);

typedef
PCSTR
CALLBACK
archive_passphrase_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

typedef
LONGLONG
CALLBACK
archive_id_lookup_callback(
    _In_opt_ PVOID ClientData,
    _In_opt_z_ PCSTR Name,
    _In_ LONGLONG Id);

typedef
PCSTR
CALLBACK
archive_name_lookup_callback(
    _In_opt_ PVOID ClientData,
    _In_ LONGLONG Id);

typedef
VOID
CALLBACK
archive_excluded_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _Inout_ struct archive_entry* Entry);

typedef
INT
CALLBACK
archive_metadata_filter_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _Inout_ struct archive_entry* Entry);

/* Version information */

DECLSPEC_IMPORT
INT
WINAPI
archive_version_number(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_version_string(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_version_details(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_zlib_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_liblzma_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_bzlib_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_liblz4_version(VOID);

/* Reading archives */

DECLSPEC_IMPORT
struct archive*
WINAPI
archive_read_new(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_all(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_bzip2(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_compress(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_gzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_lzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_lzma(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_none(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_program(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_program_signature(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command,
    _In_reads_bytes_(SignatureSize) LPCVOID Signature,
    _In_ SIZE_T SignatureSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_rpm(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_uu(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_compression_xz(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_all(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_bzip2(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_compress(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_gzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_grzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_lrzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_lz4(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_lzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_lzma(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_lzop(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_none(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_program(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_program_signature(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command,
    _In_reads_bytes_(SignatureSize) LPCVOID Signature,
    _In_ SIZE_T SignatureSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_rpm(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_uu(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_xz(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_7zip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_all(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_ar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_by_code(
    _Inout_ struct archive* Archive,
    _In_ INT FormatCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_cab(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_cpio(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_empty(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_gnutar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_iso9660(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_lha(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_mtree(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_rar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_raw(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_tar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_warc(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_xar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_zip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_zip_streamable(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_zip_seekable(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_format(
    _Inout_ struct archive* Archive,
    _In_ INT FormatCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_append_filter(
    _Inout_ struct archive* Archive,
    _In_ INT FilterCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_append_filter_program(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_append_filter_program_signature(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command,
    _In_reads_bytes_(SignatureSize) LPCVOID Signature,
    _In_ SIZE_T SignatureSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_open_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_open_callback* OpenCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_read_callback(
    _Inout_ struct archive* Archive,
    _In_ archive_read_callback* ReadCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_seek_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_seek_callback* SeekCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_skip_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_skip_callback* SkipCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_close_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_close_callback* CloseCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_switch_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_switch_callback* SwitchCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_callback_data(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_callback_data2(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ UINT Index);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_add_callback_data(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ UINT Index);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_append_callback_data(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_prepend_callback_data(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open1(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_open_callback* OpenCallback,
    _In_ archive_read_callback* ReadCallback,
    _In_opt_ archive_close_callback* CloseCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open2(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_open_callback* OpenCallback,
    _In_ archive_read_callback* ReadCallback,
    _In_opt_ archive_skip_callback* SkipCallback,
    _In_opt_ archive_close_callback* CloseCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_filename(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR FileName,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_filenames(
    _Inout_ struct archive* Archive,
    _In_ PCSTR* FileNames,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_filename_w(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCWSTR FileName,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_file(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR FileName,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_memory(
    _Inout_ struct archive* Archive,
    _In_reads_bytes_(Size) LPCVOID Buffer,
    _In_ SIZE_T Size);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_memory2(
    _Inout_ struct archive* Archive,
    _In_reads_bytes_(Size) LPCVOID Buffer,
    _In_ SIZE_T Size,
    _In_ SIZE_T ReadSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_fd(
    _Inout_ struct archive* Archive,
    _In_ INT FileDescriptor,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_FILE(
    _Inout_ struct archive* Archive,
    _Inout_ struct _iobuf* File);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_read_next_header(
    _Inout_ struct archive* Archive,
    _Outptr_ struct archive_entry** Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_next_header2(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_read_header_position(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_has_encrypted_entries(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_format_capabilities(
    _Inout_ struct archive* Archive);

_Success_(return >= 0)
DECLSPEC_IMPORT
SSIZE_T
WINAPI
archive_read_data(
    _Inout_ struct archive* Archive,
    _Out_writes_bytes_to_(Size, return) PVOID Buffer,
    _In_ SIZE_T Size);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_seek_data(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Offset,
    _In_ INT Whence);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_read_data_block(
    _Inout_ struct archive* Archive,
    _Outptr_result_bytebuffer_(*Size) LPCVOID* Buffer,
    _Out_ PSIZE_T Size,
    _Out_ PLONGLONG Offset);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_data_skip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_data_into_fd(
    _Inout_ struct archive* Archive,
    _In_ INT FileDescriptor);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_format_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_filter_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_options(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Options);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_add_passphrase(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Passphrase);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_set_passphrase_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_passphrase_callback* PassphraseCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_extract(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry,
    _In_ INT Flags);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_extract2(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry,
    _Inout_ struct archive* Destination);

DECLSPEC_IMPORT
VOID
WINAPI
archive_read_extract_set_progress_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ VOID (CALLBACK* Progress)(_In_opt_ PVOID ClientData),
    _In_opt_ PVOID ClientData);

DECLSPEC_IMPORT
VOID
WINAPI
archive_read_extract_set_skip_file(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Device,
    _In_ LONGLONG Inode);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_close(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_free(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_finish(
    _Inout_opt_ struct archive* Archive);

/* Writing archives */

DECLSPEC_IMPORT
struct archive*
WINAPI
archive_write_new(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_bytes_per_block(
    _Inout_ struct archive* Archive,
    _In_ INT BytesPerBlock);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_get_bytes_per_block(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_bytes_in_last_block(
    _Inout_ struct archive* Archive,
    _In_ INT BytesInLastBlock);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_get_bytes_in_last_block(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_skip_file(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Device,
    _In_ LONGLONG Inode);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_bzip2(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_compress(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_gzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_lzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_lzma(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_none(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_program(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_compression_xz(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter(
    _Inout_ struct archive* Archive,
    _In_ INT FilterCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_by_name(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_b64encode(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_bzip2(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_compress(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_grzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_gzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_lrzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_lz4(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_lzip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_lzma(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_lzop(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_none(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_program(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Command);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_uuencode(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_xz(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format(
    _Inout_ struct archive* Archive,
    _In_ INT FormatCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_by_name(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_7zip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_ar_bsd(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_ar_svr4(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_cpio(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_cpio_newc(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_gnutar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_iso9660(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_mtree(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_mtree_classic(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_pax(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_pax_restricted(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_raw(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_shar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_shar_dump(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_ustar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_v7tar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_warc(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_xar(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_zip(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_filter_by_ext(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR FileName);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_filter_by_ext_def(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR FileName,
    _In_z_ PCSTR DefaultExtension);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_deflate(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_store(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_open_callback* OpenCallback,
    _In_ archive_write_callback* WriteCallback,
    _In_opt_ archive_close_callback* CloseCallback);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_fd(
    _Inout_ struct archive* Archive,
    _In_ INT FileDescriptor);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_filename(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR FileName);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_filename_w(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCWSTR FileName);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_file(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR FileName);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_FILE(
    _Inout_ struct archive* Archive,
    _Inout_ struct _iobuf* File);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open_memory(
    _Inout_ struct archive* Archive,
    _Out_writes_bytes_(Size) PVOID Buffer,
    _In_ SIZE_T Size,
    _Out_opt_ PSIZE_T Used);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_header(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

_Success_(return >= 0)
DECLSPEC_IMPORT
SSIZE_T
WINAPI
archive_write_data(
    _Inout_ struct archive* Archive,
    _In_reads_bytes_(Size) LPCVOID Buffer,
    _In_ SIZE_T Size);

_Success_(return >= 0)
DECLSPEC_IMPORT
SSIZE_T
WINAPI
archive_write_data_block(
    _Inout_ struct archive* Archive,
    _In_reads_bytes_(Size) LPCVOID Buffer,
    _In_ SIZE_T Size,
    _In_ LONGLONG Offset);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_finish_entry(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_close(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_fail(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_free(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_finish(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_filter_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_option(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Module,
    _In_z_ PCSTR Option,
    _In_opt_z_ PCSTR Value);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_options(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Options);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_passphrase(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Passphrase);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_passphrase_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_passphrase_callback* PassphraseCallback);

/* Writing to disk */

DECLSPEC_IMPORT
struct archive*
WINAPI
archive_write_disk_new(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_disk_set_skip_file(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Device,
    _In_ LONGLONG Inode);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_disk_set_options(
    _Inout_ struct archive* Archive,
    _In_ INT Flags);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_disk_set_standard_lookup(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_disk_set_group_lookup(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ archive_id_lookup_callback* Lookup,
    _In_opt_ VOID (CALLBACK* Cleanup)(_In_opt_ PVOID ClientData));

DECLSPEC_IMPORT
INT
WINAPI
archive_write_disk_set_user_lookup(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ archive_id_lookup_callback* Lookup,
    _In_opt_ VOID (CALLBACK* Cleanup)(_In_opt_ PVOID ClientData));

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_write_disk_gid(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Name,
    _In_ LONGLONG Id);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_write_disk_uid(
    _Inout_ struct archive* Archive,
    _In_opt_z_ PCSTR Name,
    _In_ LONGLONG Id);

/* Reading from disk */

DECLSPEC_IMPORT
struct archive*
WINAPI
archive_read_disk_new(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_symlink_logical(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_symlink_physical(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_symlink_hybrid(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_entry_from_file(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry,
    _In_ INT FileDescriptor,
    _In_opt_ const struct stat* Stat);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_read_disk_gname(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Id);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_read_disk_uname(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Id);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_standard_lookup(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_gname_lookup(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ archive_name_lookup_callback* Lookup,
    _In_opt_ VOID (CALLBACK* Cleanup)(_In_opt_ PVOID ClientData));

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_uname_lookup(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_ archive_name_lookup_callback* Lookup,
    _In_opt_ VOID (CALLBACK* Cleanup)(_In_opt_ PVOID ClientData));

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_open(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_open_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_descend(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_can_descend(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_current_filesystem(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_current_filesystem_is_synthetic(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_current_filesystem_is_remote(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_atime_restored(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_behavior(
    _Inout_ struct archive* Archive,
    _In_ INT Flags);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_matching(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive* Matching,
    _In_opt_ archive_excluded_callback* Excluded,
    _In_opt_ PVOID ClientData);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_disk_set_metadata_filter_callback(
    _Inout_ struct archive* Archive,
    _In_opt_ archive_metadata_filter_callback* Filter,
    _In_opt_ PVOID ClientData);

/* Common operations */

DECLSPEC_IMPORT
INT
WINAPI
archive_free(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_filter_count(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_filter_bytes(
    _Inout_ struct archive* Archive,
    _In_ INT Index);

DECLSPEC_IMPORT
INT
WINAPI
archive_filter_code(
    _Inout_ struct archive* Archive,
    _In_ INT Index);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_filter_name(
    _Inout_ struct archive* Archive,
    _In_ INT Index);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_position_compressed(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_position_uncompressed(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_compression_name(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_compression(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_errno(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_error_string(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_format_name(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_format(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
VOID
WINAPI
archive_clear_error(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
VOID
__cdecl
archive_set_error(
    _Inout_ struct archive* Archive,
    _In_ INT Error,
    _In_opt_z_ _Printf_format_string_ PCSTR Format,
    ...);

DECLSPEC_IMPORT
VOID
WINAPI
archive_copy_error(
    _Inout_ struct archive* Destination,
    _In_ struct archive* Source);

DECLSPEC_IMPORT
INT
WINAPI
archive_file_count(
    _Inout_ struct archive* Archive);

/* Matching */

DECLSPEC_IMPORT
struct archive*
WINAPI
archive_match_new(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_free(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_excluded(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_path_excluded(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_exclude_pattern(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Pattern);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_exclude_pattern_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Pattern);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_exclude_pattern_from_file(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Path,
    _In_ INT NullSeparator);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_exclude_pattern_from_file_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Path,
    _In_ INT NullSeparator);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_pattern(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Pattern);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_pattern_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Pattern);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_pattern_from_file(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Path,
    _In_ INT NullSeparator);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_pattern_from_file_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Path,
    _In_ INT NullSeparator);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_path_unmatched_inclusions(
    _Inout_ struct archive* Archive);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_match_path_unmatched_inclusions_next(
    _Inout_ struct archive* Archive,
    _Outptr_ PCSTR* Pattern);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_match_path_unmatched_inclusions_next_w(
    _Inout_ struct archive* Archive,
    _Outptr_ PCWSTR* Pattern);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_time_excluded(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_time(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _In_ LONGLONG Seconds,
    _In_ LONG Nanoseconds);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_date(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _In_z_ PCSTR Date);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_date_w(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _In_z_ PCWSTR Date);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_file_time(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _In_z_ PCSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_file_time_w(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _In_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_exclude_entry(
    _Inout_ struct archive* Archive,
    _In_ INT Flags,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_owner_excluded(
    _Inout_ struct archive* Archive,
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_uid(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Id);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_gid(
    _Inout_ struct archive* Archive,
    _In_ LONGLONG Id);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_uname(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_uname_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_gname(
    _Inout_ struct archive* Archive,
    _In_z_ PCSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_include_gname_w(
    _Inout_ struct archive* Archive,
    _In_z_ PCWSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_utility_string_sort(
    _Inout_ PSTR* Strings);

/* Archive entries */

DECLSPEC_IMPORT
struct archive_entry*
WINAPI
archive_entry_clear(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
struct archive_entry*
WINAPI
archive_entry_clone(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_free(
    _Inout_opt_ struct archive_entry* Entry);

DECLSPEC_IMPORT
struct archive_entry*
WINAPI
archive_entry_new(VOID);

DECLSPEC_IMPORT
struct archive_entry*
WINAPI
archive_entry_new2(
    _Inout_opt_ struct archive* Archive);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_atime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONG
WINAPI
archive_entry_atime_nsec(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_atime_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_birthtime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONG
WINAPI
archive_entry_birthtime_nsec(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_birthtime_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_ctime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONG
WINAPI
archive_entry_ctime_nsec(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_ctime_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_dev(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_dev_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_devmajor(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_devminor(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
USHORT
WINAPI
archive_entry_filetype(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_fflags(
    _Inout_ struct archive_entry* Entry,
    _Out_opt_ PULONG Set,
    _Out_opt_ PULONG Clear);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_fflags_text(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_gid(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_gname(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_gname_utf8(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_gname_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_hardlink(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_hardlink_utf8(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_hardlink_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_ino(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_ino64(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_ino_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
USHORT
WINAPI
archive_entry_mode(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_mtime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONG
WINAPI
archive_entry_mtime_nsec(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_mtime_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_nlink(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_pathname(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_pathname_utf8(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_pathname_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
USHORT
WINAPI
archive_entry_perm(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_rdev(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_rdevmajor(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
UINT
WINAPI
archive_entry_rdevminor(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_sourcepath(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_sourcepath_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_size(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_size_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_strmode(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_symlink(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_symlink_utf8(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_symlink_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_entry_uid(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_uname(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_uname_utf8(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_uname_w(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_is_data_encrypted(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_is_metadata_encrypted(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_is_encrypted(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_atime(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Seconds,
    _In_ LONG Nanoseconds);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_unset_atime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_bhfi(
    _Inout_ struct archive_entry* Entry,
    _In_ BY_HANDLE_FILE_INFORMATION* FileInformation);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_birthtime(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Seconds,
    _In_ LONG Nanoseconds);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_unset_birthtime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_ctime(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Seconds,
    _In_ LONG Nanoseconds);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_unset_ctime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_dev(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Device);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_devmajor(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Major);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_devminor(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Minor);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_filetype(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT FileType);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_fflags(
    _Inout_ struct archive_entry* Entry,
    _In_ ULONG Set,
    _In_ ULONG Clear);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_copy_fflags_text(
    _Inout_ struct archive_entry* Entry,
    _In_z_ PCSTR Text);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_copy_fflags_text_w(
    _Inout_ struct archive_entry* Entry,
    _In_z_ PCWSTR Text);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_gid(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG GroupId);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_gname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_gname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_gname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_gname_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_gname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_hardlink(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_hardlink_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_hardlink(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_hardlink_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_hardlink_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_ino(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Inode);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_ino64(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Inode);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_link(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_link_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_link(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_link_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_link_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_mode(
    _Inout_ struct archive_entry* Entry,
    _In_ USHORT Mode);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_mtime(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Seconds,
    _In_ LONG Nanoseconds);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_unset_mtime(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_nlink(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT LinkCount);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_pathname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_pathname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_pathname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_pathname_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_pathname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_perm(
    _Inout_ struct archive_entry* Entry,
    _In_ USHORT Permissions);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_rdev(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Device);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_rdevmajor(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Major);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_rdevminor(
    _Inout_ struct archive_entry* Entry,
    _In_ UINT Minor);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_size(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Size);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_unset_size(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_sourcepath(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_sourcepath_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_symlink(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_symlink_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_symlink(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_symlink_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Path);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_symlink_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Path);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_uid(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG UserId);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_uname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_uname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_uname(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_uname_w(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCWSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_update_uname_utf8(
    _Inout_ struct archive_entry* Entry,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_is_data_encrypted(
    _Inout_ struct archive_entry* Entry,
    _In_ CHAR Encrypted);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_is_metadata_encrypted(
    _Inout_ struct archive_entry* Entry,
    _In_ CHAR Encrypted);

DECLSPEC_IMPORT
const struct stat*
WINAPI
archive_entry_stat(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_stat(
    _Inout_ struct archive_entry* Entry,
    _In_ const struct stat* Stat);

DECLSPEC_IMPORT
LPCVOID
WINAPI
archive_entry_mac_metadata(
    _Inout_ struct archive_entry* Entry,
    _Out_ PSIZE_T Size);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_copy_mac_metadata(
    _Inout_ struct archive_entry* Entry,
    _In_reads_bytes_opt_(Size) LPCVOID Data,
    _In_ SIZE_T Size);

/* Access control lists */

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_acl_clear(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_add_entry(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Type,
    _In_ INT Permissions,
    _In_ INT Tag,
    _In_ INT Qualifier,
    _In_opt_z_ PCSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_add_entry_w(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Type,
    _In_ INT Permissions,
    _In_ INT Tag,
    _In_ INT Qualifier,
    _In_opt_z_ PCWSTR Name);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_reset(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Types);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_next(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Types,
    _Out_ PINT Type,
    _Out_ PINT Permissions,
    _Out_ PINT Tag,
    _Out_ PINT Qualifier,
    _Outptr_result_maybenull_ PCSTR* Name);

DECLSPEC_IMPORT
PWSTR
WINAPI
archive_entry_acl_to_text_w(
    _Inout_ struct archive_entry* Entry,
    _Out_opt_ PSSIZE_T Length,
    _In_ INT Flags);

DECLSPEC_IMPORT
PSTR
WINAPI
archive_entry_acl_to_text(
    _Inout_ struct archive_entry* Entry,
    _Out_opt_ PSSIZE_T Length,
    _In_ INT Flags);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_from_text_w(
    _Inout_ struct archive_entry* Entry,
    _In_z_ PCWSTR Text,
    _In_ INT Type);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_from_text(
    _Inout_ struct archive_entry* Entry,
    _In_z_ PCSTR Text,
    _In_ INT Type);

DECLSPEC_IMPORT
PCWSTR
WINAPI
archive_entry_acl_text_w(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Flags);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_acl_text(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Flags);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_types(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_acl_count(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Types);

DECLSPEC_IMPORT
struct archive_acl*
WINAPI
archive_entry_acl(
    _Inout_ struct archive_entry* Entry);

/* Extended attributes */

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_xattr_clear(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_xattr_add_entry(
    _Inout_ struct archive_entry* Entry,
    _In_z_ PCSTR Name,
    _In_reads_bytes_(Size) LPCVOID Value,
    _In_ SIZE_T Size);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_xattr_count(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_xattr_reset(
    _Inout_ struct archive_entry* Entry);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_entry_xattr_next(
    _Inout_ struct archive_entry* Entry,
    _Outptr_ PCSTR* Name,
    _Outptr_result_bytebuffer_(*Size) LPCVOID* Value,
    _Out_ PSIZE_T Size);

/* Sparse files */

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_sparse_clear(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_sparse_add_entry(
    _Inout_ struct archive_entry* Entry,
    _In_ LONGLONG Offset,
    _In_ LONGLONG Length);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_sparse_count(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_sparse_reset(
    _Inout_ struct archive_entry* Entry);

_Success_(return == ARCHIVE_OK)
DECLSPEC_IMPORT
INT
WINAPI
archive_entry_sparse_next(
    _Inout_ struct archive_entry* Entry,
    _Out_ PLONGLONG Offset,
    _Out_ PLONGLONG Length);

/* Hard links */

DECLSPEC_IMPORT
struct archive_entry_linkresolver*
WINAPI
archive_entry_linkresolver_new(VOID);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_linkresolver_set_strategy(
    _Inout_ struct archive_entry_linkresolver* Resolver,
    _In_ INT FormatCode);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_linkresolver_free(
    _Inout_opt_ struct archive_entry_linkresolver* Resolver);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_linkify(
    _Inout_ struct archive_entry_linkresolver* Resolver,
    _Inout_ struct archive_entry** Entry,
    _Outptr_result_maybenull_ struct archive_entry** Spare);

DECLSPEC_IMPORT
struct archive_entry*
WINAPI
archive_entry_partial_links(
    _Inout_ struct archive_entry_linkresolver* Resolver,
    _Out_opt_ PUINT Links);

// Keep the export set shared by Windows 10 22H2 and Windows 11 21H2.
#if (NT_VERSION_MIN >= NT_VERSION_WIN10_22H2)

#define ARCHIVE_FILTER_ZSTD 14

#define ARCHIVE_FORMAT_RAR_V5 0x100000

#define ARCHIVE_EXTRACT_SAFE_WRITES (0x40000)

#define AE_SYMLINK_TYPE_UNDEFINED 0
#define AE_SYMLINK_TYPE_FILE 1
#define AE_SYMLINK_TYPE_DIRECTORY 2

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libzstd_version(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_zstd(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_format_rar5(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_add_filter_zstd(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_match_set_inclusion_recursion(
    _Inout_ struct archive* Archive,
    _In_ INT Enabled);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_symlink_type(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_symlink_type(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Type);

#endif // NT_VERSION_MIN >= NT_VERSION_WIN10_22H2

#if (NT_VERSION_MIN >= NT_VERSION_WIN11_22H2)

#define ARCHIVE_FORMAT_CPIO_PWB (ARCHIVE_FORMAT_CPIO | 7)

#define ARCHIVE_ENTRY_DIGEST_MD5 0x00000001
#define ARCHIVE_ENTRY_DIGEST_RMD160 0x00000002
#define ARCHIVE_ENTRY_DIGEST_SHA1 0x00000003
#define ARCHIVE_ENTRY_DIGEST_SHA256 0x00000004
#define ARCHIVE_ENTRY_DIGEST_SHA384 0x00000005
#define ARCHIVE_ENTRY_DIGEST_SHA512 0x00000006

DECLSPEC_IMPORT
INT
WINAPI
archive_read_support_filter_by_code(
    _Inout_ struct archive* Archive,
    _In_ INT FilterCode);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_cpio_bin(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_cpio_odc(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_set_format_cpio_pwb(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_open2(
    _Inout_ struct archive* Archive,
    _In_opt_ PVOID ClientData,
    _In_opt_ archive_open_callback* OpenCallback,
    _In_ archive_write_callback* WriteCallback,
    _In_opt_ archive_close_callback* CloseCallback,
    _In_opt_ archive_free_callback* FreeCallback);

DECLSPEC_IMPORT
PCUCHAR
WINAPI
archive_entry_digest(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Type);

#endif // NT_VERSION_MIN >= NT_VERSION_WIN11_22H2

#if (NT_VERSION_MIN >= NT_VERSION_WIN11_23H2)
#define ARCHIVE_READDISK_NO_SPARSE (0x0080)
#endif // NT_VERSION_MIN >= NT_VERSION_WIN11_23H2

// Earlier releases only gained these exports through servicing updates.
#if (NT_VERSION_MIN >= NT_VERSION_WIN11_25H2)

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_liblzo2_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libexpat_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libbsdxml_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libxml2_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_mbedtls_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_nettle_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_openssl_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libmd_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_commoncrypto_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_cng_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_wincrypt_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_librichacl_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libacl_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libattr_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libiconv_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libpcre_version(VOID);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_libpcre2_version(VOID);

DECLSPEC_IMPORT
INT
WINAPI
archive_read_open_filenames_w(
    _Inout_ struct archive* Archive,
    _In_ PCWSTR* FileNames,
    _In_ SIZE_T BlockSize);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_lzma(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_xz(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_bzip2(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
INT
WINAPI
archive_write_zip_set_compression_zstd(
    _Inout_ struct archive* Archive);

DECLSPEC_IMPORT
LONGLONG
WINAPI
archive_parse_date(
    _In_ LONGLONG Now,
    _In_z_ PCSTR Date);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_filetype_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_gid_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_link_to_hardlink(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_hardlink_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_perm_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_rdev_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
VOID
WINAPI
archive_entry_set_link_to_symlink(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_uid_is_set(
    _Inout_ struct archive_entry* Entry);

DECLSPEC_IMPORT
PCSTR
WINAPI
archive_entry_copy_fflags_text_len(
    _Inout_ struct archive_entry* Entry,
    _In_reads_(Length) PCSTR Text,
    _In_ SIZE_T Length);

DECLSPEC_IMPORT
INT
WINAPI
archive_entry_set_digest(
    _Inout_ struct archive_entry* Entry,
    _In_ INT Type,
    _In_ PCUCHAR Digest);

#endif // NT_VERSION_MIN >= NT_VERSION_WIN11_25H2

EXTERN_C_END

#endif // NTDDI_VERSION >= NTDDI_WIN10_RS4 && NT_VERSION_MIN >= NT_VERSION_WIN10_RS4
