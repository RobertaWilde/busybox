#include <errno.h>

int *bb_errno;

__attribute__((constructor)) static void mktemp_security_init_bb_errno(void)
{
	bb_errno = __errno_location();
}
