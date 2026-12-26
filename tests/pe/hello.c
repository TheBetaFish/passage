/* SPDX-License-Identifier: 0BSD */
typedef void *HANDLE;
typedef unsigned long DWORD;
typedef int BOOL;

#define STD_OUTPUT_HANDLE ((DWORD)-11)

/* Microsoft Learn: GetStdHandle, WriteFile, and ExitProcess API contracts. */
__attribute__((dllimport)) HANDLE GetStdHandle(DWORD standard_handle);
__attribute__((dllimport)) BOOL WriteFile(HANDLE file, const void *buffer,
                                          DWORD bytes_to_write,
                                          DWORD *bytes_written,
                                          void *overlapped);
__attribute__((dllimport, noreturn)) void ExitProcess(DWORD exit_code);

void entry(void)
{
    static const char message[] = "hello from M0\r\n";
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD bytes_written;

    (void)WriteFile(output, message, (DWORD)(sizeof(message) - 1U),
                    &bytes_written, 0);
    ExitProcess(0);
}
