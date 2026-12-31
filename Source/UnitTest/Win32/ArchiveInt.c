#include "../UnitTest.h"

#include <KNSoft/NDK/Win32/ArchiveInt.h>

#ifdef ARCHIVE_OK
#pragma comment(lib, LIB_DIR"KNSoft.NDK.ArchiveInt.lib")
#endif

TEST_FUNC(ArchiveInt)
{
#ifdef ARCHIVE_OK
    static const BYTE Gzip[] = {
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xFF, 0xF3, 0x73,
        0xF1, 0x06, 0x00, 0xC1, 0x6B, 0x5E, 0xF0, 0x03, 0x00, 0x00, 0x00
    };
    struct archive_entry* Entry;
    struct archive* Archive = archive_read_new();
    CHAR Buffer[3];

    if (!Archive)
    {
        TEST_FAIL("archive_read_new failed");
        return;
    }

    TEST_OK(archive_read_support_filter_gzip(Archive) == ARCHIVE_OK);
    TEST_OK(archive_read_support_format_raw(Archive) == ARCHIVE_OK);
    TEST_OK(archive_read_open_memory(Archive, Gzip, sizeof(Gzip)) == ARCHIVE_OK);
    TEST_OK(archive_read_next_header(Archive, &Entry) == ARCHIVE_OK);
    TEST_OK(archive_read_data(Archive, Buffer, sizeof(Buffer)) == sizeof(Buffer) &&
            RtlEqualMemory(Buffer, "NDK", sizeof(Buffer)));
    TEST_OK(archive_read_next_header(Archive, &Entry) == ARCHIVE_EOF);
    TEST_OK(archive_read_free(Archive) == ARCHIVE_OK);
#else
    TEST_SKIP("ArchiveInt requires NT_VERSION_MIN >= NT_VERSION_WIN10_RS4");
#endif
}
