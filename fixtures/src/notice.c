#include <stdio.h>

/* This training executable prints a fixed string if launched outside ATW.
   The analyzer never launches it. The URL is inert fixture data. */
static const char endpoint_note[] = "https://telemetry.example.test/health";

__attribute__((noinline)) void write_notice(void) {
    puts(endpoint_note);
}

int main(void) {
    write_notice();
    return 0;
}
