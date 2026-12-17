// Entry point of a translated executable: the images were loaded by their
// constructors; run the original's main.
#include "xl.h"
#ifndef XL_MAIN_IMAGE
#define XL_MAIN_IMAGE "stl"
#endif
int main(int argc, char **argv, char **envp)
{
    return xl_run_main(XL_MAIN_IMAGE, argc, argv, envp);
}
