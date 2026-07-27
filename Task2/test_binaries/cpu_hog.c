#include <stdint.h>
#include <stdio.h>

int main(void)
{
    volatile uint64_t counter = 0;

    puts("cpu_hog: starting endless CPU loop");
    while (1) {
        counter++;
    }
}

