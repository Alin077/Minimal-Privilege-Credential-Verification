#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    size_t block_size = 1024 * 1024;
    size_t count = 0;
    void **blocks = NULL;

    puts("memory_hog: allocating memory until sandbox terminates it");

    while (1) {
        void **new_blocks = realloc(blocks, sizeof(void *) * (count + 1));
        if (new_blocks == NULL) {
            return 2;
        }

        blocks = new_blocks;
        blocks[count] = malloc(block_size);
        if (blocks[count] == NULL) {
            return 3;
        }

        memset(blocks[count], 0x41, block_size);
        count++;
        printf("memory_hog: allocated %zu MB\n", count);
        sleep(1);
    }
}

