#include <stdio.h>
#include <unistd.h>

int main() {
    printf("Infinite loop program started.\n");
    while (1) {
        sleep(1);
    }
    return 0;
}
