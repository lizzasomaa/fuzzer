#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <locale.h>
#include "cover.h"

/*1. читаем содержимое файла
  2. делаем мутацию в содержимом, сохраняем
  3. запускаем vuln10.exe
  4. если нет падений, то анализируем покрытие - запускаем dynamorio
  4. получаем current.log, сравниваем с first.log
*/

unsigned char* load_file(const char* path, size_t* size)
{
    FILE* f = fopen(path, "rb");
    if (!f) {
        printf("Error: cannot open file %s\n", path);
        return NULL;
    }

    fseek(f, 0, SEEK_END);
    *size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char* buffer = (unsigned char*)malloc(*size);

    fread(buffer, 1, *size, f);
    fclose(f);

    return buffer;
}

void change_one_byte(unsigned char* data, size_t size, size_t offset, unsigned char value)
{
    if (offset >= size)
        return;

    data[offset] = value;
}

void change_several_bytes(unsigned char* data, size_t size, size_t offset, const unsigned char* values, size_t count)
{
    if (offset >= size)
        return;

    if (offset + count > size)
        count = size - offset;

    memcpy(data + offset, values, count);
}

unsigned char* append_bytes(unsigned char* data, size_t* size, const unsigned char* values, size_t count)
{
    unsigned char* new_buf = (unsigned char*)realloc(data, *size + count);

    memcpy(new_buf + *size, values, count);
    *size += count;
    return new_buf;
}

typedef struct {
    unsigned long long value;
    size_t size; // сколько байт нужно записать
} Boundary;

Boundary boundaries[] = {
	{0x00, 1}, {0xFF, 1}, {0x7F, 1}, {0x80, 1}, //0, 255, 127, 128
	{0x0000, 2}, {0xFFFF, 2}, {0x7FFF, 2}, {0x8000, 2}, //0, 65535, 32767, 32768
	{0x00000000, 4}, {0xFFFFFFFF, 4}, {0x7FFFFFFF, 4}, {0x80000000, 4}, //0, 4294967295, 2147483647, 2147483648
};

/*1. Берём набор граничных значений
2. Выбираем размер мутации (1–4 байта)
3. Для каждого значения:
       Для каждого offset в заголовке:
             Записать значение
             Запустить vuln.exe
             Восстановить файл*/

void dump_buffer(unsigned char* data,
    unsigned char* original,
    size_t size)
{
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);

    for (size_t i = 0; i < size; i++)
    {
        // новая строка каждые 16 байт
        if (i % 16 == 0)
            printf("\n%04zu : ", i);

        if (data[i] != original[i])
        {
            // подсветка изменённого байта (красный)
            SetConsoleTextAttribute(hConsole,
                FOREGROUND_RED | FOREGROUND_INTENSITY);

            printf("%02X ", data[i]);

            // вернуть обычный цвет
            SetConsoleTextAttribute(hConsole,
                FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
        }
        else
        {
            printf("%02X ", data[i]);
        }
    }

    printf("\n\n");
}

void auto_fuzz(unsigned char* data, size_t size)
{
    unsigned char* original = (unsigned char*)malloc(size);
    memcpy(original, data, size);

    LogData baseLog = prepare_log("first.log");

    size_t num_boundaries = sizeof(boundaries) / sizeof(boundaries[0]);
    size_t fuzz_limit = (48 < size) ? 48 : size;

    for (size_t b = 0; b < num_boundaries; b++)
    {
        Boundary bd = boundaries[b];

        for (size_t offset = 0; offset + bd.size <= fuzz_limit; offset++)
        {
            MutationInfo m = { offset, bd.size, bd.value };

            // применяем мутацию
            if (bd.size == 1)
                change_one_byte(data, size, offset, (unsigned char)bd.value);
            else
            {
                unsigned char buffer[8];
                for (size_t i = 0; i < bd.size; i++)
                    buffer[i] = (bd.value >> (i * 8)) & 0xFF;
                change_several_bytes(data, size, offset, buffer, bd.size);
            }

            printf("\n=== Mutation: size=%zu offset=%zu value=0x%llX ===\n", bd.size, offset, bd.value);
            dump_buffer(data, original, size);
            save_file("config_10", data, size);

            // проверка краша и анализ покрытия
            coverage_analysis(&baseLog, data, size, &m);

            // откат файла
            memcpy(data, original, size);
        }
    }

    free(original);
    free(baseLog.coverage);
}


void find_separators(unsigned char* data, size_t size)
{
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);

    const char separators[] = ",:=;";

    printf("\n==== Найденные разделители ====\n");

    for (size_t i = 0; i < size; i++)
    {
        bool is_sep = false;

        for (size_t s = 0; s < sizeof(separators) - 1; s++)
        {
            if (data[i] == (unsigned char)separators[s])
            {
                is_sep = true;
                break;
            }
        }

        if (is_sep)
        {
            // выводим контекст ±8 байт
            size_t start = (i >= 8) ? i - 8 : 0;
            size_t end = (i + 8 < size) ? i + 8 : size - 1;

            printf("\nOffset %04zu : ", i);

            for (size_t j = start; j <= end; j++)
            {
                if (j == i)
                {
                    // красный цвет для разделителя
                    SetConsoleTextAttribute(hConsole, FOREGROUND_RED | FOREGROUND_INTENSITY);
                    printf("%02X ", data[j]);
                    // вернуть обычный цвет
                    SetConsoleTextAttribute(hConsole,
                        FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
                }
                else
                {
                    printf("%02X ", data[j]);
                }
            }

            // вывод ASCII символа разделителя
            printf(" <- '%c'\n", data[i]);
        }
    }

    printf("\n");
}

//расширение значения 
unsigned char* expand_value(unsigned char* data,
    size_t* size,
    size_t value_end, //где ;
    const unsigned char* payload,
    size_t payload_size)
{
    unsigned char* new_buf =
        (unsigned char*)realloc(data, *size + payload_size);

    if (!new_buf)
        return data;

    //сдвигаем хвост файла
    memmove(new_buf + value_end + payload_size, new_buf + value_end, *size - value_end);

    //вставляем payload в конец значения
    memcpy(new_buf + value_end, payload, payload_size);

    *size += payload_size;

    return new_buf;
}


int show_menu()
{
    int choice;

    printf("\n=============================\n");
    printf("1 - Ручной патч\n");
    printf("2 - Запуск программы\n");
    printf("3 - Автофаззинг\n");
    printf("0 - Выход\n");
    printf("=============================\n");
    printf("Выбор: ");

    scanf("%d", &choice);

    return choice;
}

void launch_program(LogData* baseLog, unsigned char* data, size_t size)
{
    MutationInfo m = { 0 }; // пустой патч
    printf("\nЗапуск программы...\n");
    coverage_analysis(baseLog, data, size, &m);
}

void manual_patch(unsigned char* data, size_t* size)
{
    while (1)
    {
        int mode;
        printf("\nРучной патч - выберите действие:\n");
        printf("1 - Изменить байт/байты\n");
        printf("2 - Дозаписать байты в конец файла\n");
        printf("3 - Найти разделители (, : = ;)\n");
        printf("0 - Выйти из ручного режима\n");
        printf("Выбор: ");
        scanf("%d", &mode);

        if (mode == 0)
            break;

        if (mode == 1)
        {
            size_t offset;
            unsigned int value;
            size_t patch_size;

            unsigned char* original = (unsigned char*)malloc(*size);
            memcpy(original, data, *size);

            printf("\n==== ДО ИЗМЕНЕНИЙ ====\n");
            dump_buffer(data, original, *size);

            printf("\nOffset: ");
            scanf("%zu", &offset);

            printf("Сколько байт изменить? ");
            scanf("%zu", &patch_size);

            printf("Value (hex): 0x");
            scanf("%x", &value);

            if (offset >= *size)
            {
                printf("Offset вне диапазона файла!\n");
                continue;
            }

            if (patch_size == 1)
                change_one_byte(data, *size, offset, (unsigned char)value);
            else
            {
                unsigned char buffer[8];
                for (size_t i = 0; i < patch_size; i++)
                    buffer[i] = (value >> (i * 8)) & 0xFF;
                change_several_bytes(data, *size, offset, buffer, patch_size);
            }

            printf("\n==== ПОСЛЕ ИЗМЕНЕНИЙ ====\n");
            dump_buffer(data, original, *size);

            save_file("config_10", data, *size);

            free(original);

            printf("\nПатч применён.\n");
        }
        else if (mode == 2)
        {
            unsigned char* original = (unsigned char*)malloc(*size);
            memcpy(original, data, *size);

            printf("\n==== ДО ИЗМЕНЕНИЙ ====\n");
            dump_buffer(data, original, *size);

            size_t num_bytes;
            printf("\nСколько байт добавить в конец файла? ");
            scanf("%zu", &num_bytes);

            unsigned char* buffer = (unsigned char*)malloc(num_bytes);
            for (size_t i = 0; i < num_bytes; i++)
            {
                unsigned int v;
                printf("Введите байт %zu (hex): 0x", i);
                scanf("%x", &v);
                buffer[i] = (unsigned char)v;
            }

            data = append_bytes(data, size, buffer, num_bytes);

            save_file("config_10", data, *size);

            printf("\nДозапись выполнена. Новый размер файла: %zu\n", *size);

            free(buffer);
        }
        else if (mode == 3)
        {
            find_separators(data, *size);
        }
        else
        {
            printf("Неизвестный режим\n");
        }
    }
}

int main()
{
    setlocale(LC_ALL, "Russian");

    size_t size;
    unsigned char* data = load_file("config_10", &size);

    if (!data)
        return 0;

    printf("File loaded, size = %zu bytes\n", size);

    // Проверяем, есть ли first.log
    FILE* fcheck = fopen("first.log", "r");
    if (!fcheck)
    {
        printf("\nfirst.log не найден. Запуск программы для создания baseline coverage...\n");

        LogData tempLog = { 0 };
        MutationInfo dummy = { 0 }; // без мутаций

        // Сохраняем исходный файл на всякий случай
        save_file("config_10", data, size);

        // Запускаем программу для создания baseline coverage
        coverage_analysis(&tempLog, data, size, &dummy);

        // Переименуем current.log в first.log
        if (MoveFileA("current.log", "first.log"))
            printf("first.log создана.\n");
        else
            printf("Ошибка создания first.log: %lu\n", GetLastError());
    }
    else
    {
        fclose(fcheck);
    }

    // Загружаем baseline coverage
    LogData baseLog = prepare_log("first.log");

    // Главное интерактивное меню
    while (1)
    {
        int choice = show_menu();

        switch (choice)
        {
        case 1:
            manual_patch(data, &size);   // теперь с дозаписью
            break;

        case 2:
            launch_program(&baseLog, data, size);
            break;

        case 3:
            auto_fuzz(data, size);
            break;

        case 0:
            printf("Выход...\n");
            free(baseLog.coverage);
            free(data);
            return 0;

        default:
            printf("Неизвестная команда\n");
        }
    }
}