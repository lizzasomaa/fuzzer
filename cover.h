#ifndef COVER_H
#define COVER_H

#include <stdint.h>

// Структура для хранения покрытия кода
typedef struct {
    uint32_t min_offset;
    uint32_t max_offset;
    uint32_t cov_size;
    int unique_count;
    char* coverage;
} LogData;

typedef struct
{
    size_t offset;
    size_t size;
    unsigned long long value;
} MutationInfo;

// Функции для анализа покрытия

int save_file(const char* path, unsigned char* data, size_t size);
LogData prepare_log(const char* filename);
void compare_logs(LogData* a, LogData* b);
bool run_dynamorio(MutationInfo* mutation);
bool coverage_analysis(LogData* baseLog, unsigned char* data, size_t size, MutationInfo* mutation);

#endif // COVER_H