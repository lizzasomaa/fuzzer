#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <locale.h>
#include <windows.h>
#include "cover.h"
#include <DbgHelp.h>
#include <direct.h>

#pragma comment(lib, "Dbghelp.lib")

#define LINE_LEN 256

int save_file(const char* path, unsigned char* data, size_t size)
{
    FILE* f = fopen(path, "wb");
    if (!f) {
        printf("Error: cannot save file %s\n", path);
        return 0;
    }

    fwrite(data, 1, size, f);
    fclose(f);

    return 1;
}

LogData prepare_log(const char* filename) {
    LogData data = { 0 };

    FILE* fp = fopen(filename, "r");
    if (!fp) {
        perror("Не удалось открыть файл");
        return data;
    }

    char line[LINE_LEN];

    uint32_t min_offset = UINT_MAX;
    uint32_t max_offset = 0;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "module[", 7) == 0) {
            int module_num;

            if (sscanf(line, "module[%d]:", &module_num) == 1 && module_num == 0) {
                uint32_t offset;

                if (sscanf(line, "module[%*d]: %x", &offset) == 1) {
                    if (offset < min_offset)
                        min_offset = offset;

                    if (offset > max_offset)
                        max_offset = offset;
                }
            }
        }
    }

    data.min_offset = min_offset;
    data.max_offset = max_offset;
    data.cov_size = max_offset - min_offset + 1;

    printf("min_offset = 0x%x\n", data.min_offset);
    printf("max_offset = 0x%x\n", data.max_offset);

    data.coverage = (char*)calloc(data.cov_size, sizeof(char));

    fseek(fp, 0, SEEK_SET);

    int unique_count = 0;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "module[", 7) == 0) {
            int module_num;

            if (sscanf(line, "module[%d]:", &module_num) == 1 && module_num == 0) {
                uint32_t offset;

                if (sscanf(line, "module[%*d]: %x", &offset) == 1) {
                    uint32_t idx = offset - min_offset;

                    if (data.coverage[idx] == 0) {
                        data.coverage[idx] = 1;
                        unique_count++;
                    }
                }
            }
        }
    }

    data.unique_count = unique_count;

    fclose(fp);
    return data;
}

char* normalize(LogData* log, uint32_t global_min, uint32_t global_size) {

    char* norm = (char*)calloc(global_size, sizeof(char));
    if (!norm) return NULL;

    for (uint32_t i = 0; i < log->cov_size; i++) {

        if (log->coverage[i]) {

            uint32_t offset = log->min_offset + i;
            uint32_t idx = offset - global_min;

            norm[idx] = 1;
        }
    }

    return norm;
}

void compare_logs(LogData* a, LogData* b) {

    uint32_t global_min = (a->min_offset < b->min_offset)
        ? a->min_offset
        : b->min_offset;

    uint32_t global_max = (a->max_offset > b->max_offset)
        ? a->max_offset
        : b->max_offset;

    uint32_t global_size = global_max - global_min + 1;

    printf("\nGLOBAL RANGE: 0x%x - 0x%x\n", global_min, global_max);

    char* normA = normalize(a, global_min, global_size);
    char* normB = normalize(b, global_min, global_size);

    int common = 0;
    int onlyA = 0;
    int onlyB = 0;

    for (uint32_t i = 0; i < global_size; i++) {

        if (normA[i] && normB[i])
            common++;

        else if (normA[i] && !normB[i]) {
            onlyA++;
        }

        else if (!normA[i] && normB[i]) {
            onlyB++;
        }
    }

    int total = common + onlyA + onlyB;

    printf("\n--- RESULT ---\n");
    printf("Common blocks : %d\n", common);
    printf("Only A blocks : %d\n", onlyA);
    printf("Only B blocks : %d\n", onlyB);

    free(normA);
    free(normB);
}

void log_crash(DWORD code, CONTEXT* ctx, MutationInfo* m)
{
    FILE* f = fopen("C:\\project\\mbks1\\mbks1\\crash.log", "a");

    if (!f)
        return;

    fprintf(f, "\n==== CRASH ====\n");
    fprintf(f, "Exception: 0x%08X\n", code);

    fprintf(f, "EIP: 0x%08X\n", ctx->Eip);
    fprintf(f, "ESP: 0x%08X\n", ctx->Esp);
    fprintf(f, "EAX: 0x%08X\n", ctx->Eax);

    if (m)
    {
        fprintf(f, "Mutation:\n");
        fprintf(f, "  Offset: %zu\n", m->offset);
        fprintf(f, "  Size: %zu\n", m->size);
        fprintf(f, "  Value: 0x%llX\n", m->value);
    }

    fclose(f);
}

void save_config_if_interesting(unsigned char* data, size_t size, LogData* baseLog, MutationInfo* mutation, bool crashed)
{
    // создаём папку, если нет
    _mkdir("saved_configs");

    static int counter = 1;
    char filename[256];

    if (crashed)
    {
        sprintf(filename, "saved_configs/config_crash_%04d", counter++);
        if (save_file(filename, data, size))
            printf("Конфиг при падении сохранён: %s\n", filename);
    }
    else
    {
        // сравниваем количество уникальных блоков
        LogData newLog = prepare_log("current.log");
        if (newLog.unique_count != baseLog->unique_count)
        {
            sprintf(filename, "saved_configs/config_cov_%04d", counter++);
            if (save_file(filename, data, size))
                printf("Конфиг с новым покрытием сохранён: %s\n", filename);
        }
        free(newLog.coverage);
    }
}

// Запуск программы для проверки крашей
bool run_debugger(MutationInfo* mutation)
{
    STARTUPINFOA si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);

    if (!CreateProcessA(
        "C:\\project\\mbks1\\mbks1\\vuln10.exe",
        NULL, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS,
        NULL, NULL, &si, &pi))
    {
        printf("CreateProcess failed: %lu\n", GetLastError());
        return false;
    }

    DEBUG_EVENT dbgEvent;
    bool crashed = false;

    while (true)
    {
        if (!WaitForDebugEvent(&dbgEvent, INFINITE))
            break;

        DWORD continueStatus = DBG_CONTINUE;

        switch (dbgEvent.dwDebugEventCode)
        {
        case EXCEPTION_DEBUG_EVENT:
        {
            EXCEPTION_DEBUG_INFO* ex = &dbgEvent.u.Exception;
            DWORD code = ex->ExceptionRecord.ExceptionCode;

            // Проверяем на серьёзный краш
            if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_STACK_OVERFLOW || code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED)
            {
                HANDLE hThread = OpenThread(
                    THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME,
                    FALSE, dbgEvent.dwThreadId);

                if (hThread)
                {
                    CONTEXT ctx;
                    ctx.ContextFlags = CONTEXT_FULL;
                    SuspendThread(hThread);
                    if (GetThreadContext(hThread, &ctx))
                        log_crash(code, &ctx, mutation);  // логируем краш
                    ResumeThread(hThread);
                    CloseHandle(hThread);
                }

                crashed = true;
                continueStatus = DBG_EXCEPTION_NOT_HANDLED;

                TerminateProcess(pi.hProcess, 1);
                goto cleanup;
            }
            break;
        }

        case EXIT_PROCESS_DEBUG_EVENT:
            goto cleanup;  // процесс завершился нормально

        default:
            break;
        }

        ContinueDebugEvent(dbgEvent.dwProcessId, dbgEvent.dwThreadId, continueStatus);
    }

cleanup:
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return crashed;
}


// Запуск DynamoRIO для сбора coverage
bool run_dynamorio_process(MutationInfo* mutation, bool silent)
{
    STARTUPINFOA si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);

    // если silent, перенаправляем stdout/stderr в NUL
    HANDLE hOut = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    if (silent)
    {
        hOut = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hOut;
        si.hStdError = hOut;
        si.hStdInput = NULL;
    }

    char cmd[1024];
    sprintf(cmd,
        "C:\\DynamoRIO-Windows-11.91.20499\\bin32\\drrun.exe -t drcov -dump_text -- C:\\project\\mbks1\\mbks1\\vuln10.exe");

    if (!CreateProcessA(
        NULL,       // имя приложения
        cmd,        // командная строка
        NULL,       // lpProcessAttributes
        NULL,       // lpThreadAttributes
        TRUE,       
        0,
        NULL,
        NULL,
        &si,
        &pi))
    {
        if (!silent)
            printf("CreateProcess (DynamoRIO) failed: %lu\n", GetLastError());
        if (hOut) CloseHandle(hOut);
        return false;
    }

    // ждём завершения процесса
    WaitForSingleObject(pi.hProcess, INFINITE);

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (hOut) CloseHandle(hOut);

    // переносим лог
    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA("drcov.vuln10.exe.*.proc.log", &fd);
    if (hFind != INVALID_HANDLE_VALUE)
    {
        DeleteFileA("current.log");          // удаляем старый
        MoveFileA(fd.cFileName, "current.log"); // переименовываем новый
        FindClose(hFind);
        return true;
    }
    else
    {
        if (!silent)
            printf("Coverage log not found!\n");
        return false;
    }
}

bool coverage_analysis(LogData* baseLog, unsigned char* data, size_t size, MutationInfo* mutation)
{
    // первый запуск — проверка на краш
    bool crashed = run_debugger(mutation);

    if (crashed)
    {
        save_config_if_interesting(data, size, baseLog, mutation, true);
        return true;
    }

    // второй запуск — сбор покрытия
    run_dynamorio_process(mutation, true);

    LogData logB = prepare_log("current.log");

    if (baseLog->coverage && logB.coverage)
        compare_logs(baseLog, &logB);

    free(logB.coverage);

    save_config_if_interesting(data, size, baseLog, mutation, false);

    return false;
}


