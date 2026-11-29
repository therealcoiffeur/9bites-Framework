/*
    Simply print "Hello World!"

    Build for macOS Intel (x86_64):
        xcrun clang -arch x86_64 -dynamiclib -o hello_world_x86_64.dylib hello_world.c

    Build for macOS Apple Silicon (arm64):
        xcrun clang -arch arm64 -dynamiclib -o hello_world_arm64.dylib hello_world.c

    Build a universal macOS dylib:
        xcrun lipo -create hello_world_x86_64.dylib hello_world_arm64.dylib -output hello_world_universal.dylib
 */

#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor))
static void hello_world(void)
{
    static const char message[] = "Hello World!\n";
    (void)write(STDOUT_FILENO, message, sizeof(message) - 1);
    exit(69);
}