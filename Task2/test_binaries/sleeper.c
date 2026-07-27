#include <stdio.h>
#include <unistd.h>

int main(void)
{
    puts("sleeper: sleeping for a long time");
    sleep(60);
    puts("sleeper: finished");
    return 0;
}

