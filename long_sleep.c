#include <stdio.h>
#include <unistd.h>

int main() {
    printf("Long sleep program: sleeping for 15 seconds.\n");
    sleep(15);
    printf("Woke up.\n");
    return 0;
}
