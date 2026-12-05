//kbuild:lib-y += temp_dir_check.o
/* vi: set sw=4 ts=4: */
/*
 * Secure temporary-directory checks and directory-fd based creation.
 */
#include "libbb.h"

#define BB_TEMP_SUFFIX_LEN 6

static int validate_temp_dir_stat(struct bb_temp_dir_check *check,
		const struct stat *st)
{
	check->actual_mode = st->st_mode & BB_TEMP_DIR_MODE_MASK;
	check->owner = st->st_uid;
	check->dev = st->st_dev;
	check->ino = st->st_ino;

	if (!S_ISDIR(st->st_mode)) {
		errno = ENOTDIR;
		return -1;
	}

	if ((check->expected_mode & BB_TEMP_DIR_MODE_MASK) !=
			check->actual_mode) {
		errno = EPERM;
		return -1;
	}

	if (check->expected_owner != BB_TEMP_DIR_ANY_OWNER &&
			check->owner != check->expected_owner &&
			!(check->flags & BB_TEMP_DIR_CHECK_TRUST_ROOT_OWNER &&
				check->owner == 0)) {
		errno = EPERM;
		return -1;
	}

	return 0;
}

int FAST_FUNC bb_temp_dir_check(struct bb_temp_dir_check *check)
{
	struct stat st;

	if (!check || !check->directory || check->directory[0] == '\0') {
		errno = EINVAL;
		return -1;
	}

	check->dirfd = -1;
	if (fstatat(AT_FDCWD, check->directory, &st,
				AT_SYMLINK_NOFOLLOW) != 0)
		return -1;

	return validate_temp_dir_stat(check, &st);
}

int FAST_FUNC bb_temp_dir_open_checked(struct bb_temp_dir_check *check)
{
	struct stat st;
	int dirfd;

	if (!check || !check->directory || check->directory[0] == '\0') {
		errno = EINVAL;
		return -1;
	}

	check->dirfd = -1;
	dirfd = open(check->directory,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dirfd < 0)
		return -1;

	if (fstat(dirfd, &st) != 0 ||
			validate_temp_dir_stat(check, &st) != 0) {
		int saved_errno = errno;
		close(dirfd);
		errno = saved_errno;
		return -1;
	}

	check->dirfd = dirfd;
	return 0;
}

int FAST_FUNC bb_temp_dir_is_unchanged(const struct bb_temp_dir_check *check)
{
	struct stat st;

	if (!check || check->dirfd < 0) {
		errno = EINVAL;
		return -1;
	}

	if (fstatat(AT_FDCWD, check->directory, &st,
				AT_SYMLINK_NOFOLLOW) != 0)
		return -1;

	if (!S_ISDIR(st.st_mode) || st.st_dev != check->dev ||
			st.st_ino != check->ino) {
		errno = ESTALE;
		return -1;
	}

	return 0;
}

static char *temp_suffix_start(char *template)
{
	size_t length = strlen(template);

	if (length < BB_TEMP_SUFFIX_LEN ||
			memcmp(template + length - BB_TEMP_SUFFIX_LEN,
				"XXXXXX", BB_TEMP_SUFFIX_LEN) != 0) {
		errno = EINVAL;
		return NULL;
	}

	return template + length - BB_TEMP_SUFFIX_LEN;
}

static void fill_temp_suffix(char *suffix)
{
	static const char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		"abcdefghijklmnopqrstuvwxyz"
		"0123456789";
	unsigned char random_bytes[BB_TEMP_SUFFIX_LEN];
	int random_fd;
	size_t i;

	random_fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (random_fd >= 0) {
		ssize_t got = read(random_fd, random_bytes,
				sizeof(random_bytes));
		close(random_fd);
		if (got == (ssize_t)sizeof(random_bytes)) {
			for (i = 0; i < BB_TEMP_SUFFIX_LEN; i++)
				suffix[i] = alphabet[random_bytes[i] %
					(sizeof(alphabet) - 1)];
			suffix[BB_TEMP_SUFFIX_LEN] = '\0';
			return;
		}
	}

	{
		struct timespec now;
		unsigned int seed;

		clock_gettime(CLOCK_MONOTONIC, &now);
		seed = (unsigned int)now.tv_nsec ^
			(unsigned int)now.tv_sec ^ (unsigned int)getpid();
		for (i = 0; i < BB_TEMP_SUFFIX_LEN; i++) {
			seed = seed * 1103515245u + 12345u;
			random_bytes[i] = (unsigned char)(seed >> 16);
			suffix[i] = alphabet[random_bytes[i] %
				(sizeof(alphabet) - 1)];
		}
		suffix[BB_TEMP_SUFFIX_LEN] = '\0';
	}
}

int FAST_FUNC bb_mkstemp_at(int dirfd, char *template)
{
	char *suffix;
	int attempt;

	if (dirfd < 0 || !template) {
		errno = EINVAL;
		return -1;
	}
	suffix = temp_suffix_start(template);
	if (!suffix)
		return -1;

	for (attempt = 0; attempt < 128; attempt++) {
		int fd;

		fill_temp_suffix(suffix);
		fd = openat(dirfd, template,
				O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (fd >= 0) {
			if (fchmod(fd, 0600) != 0) {
				int saved_errno = errno;
				close(fd);
				unlinkat(dirfd, template, 0);
				errno = saved_errno;
				return -1;
			}
			return fd;
		}
		if (errno != EEXIST)
			return -1;
	}

	errno = EEXIST;
	return -1;
}

char *FAST_FUNC bb_mkdtemp_at(int dirfd, char *template)
{
	char *suffix;
	int attempt;

	if (dirfd < 0 || !template) {
		errno = EINVAL;
		return NULL;
	}
	suffix = temp_suffix_start(template);
	if (!suffix)
		return NULL;

	for (attempt = 0; attempt < 128; attempt++) {
		fill_temp_suffix(suffix);
		if (mkdirat(dirfd, template, 0700) == 0) {
			if (fchmodat(dirfd, template, 0700, 0) != 0) {
				int saved_errno = errno;
				unlinkat(dirfd, template, AT_REMOVEDIR);
				errno = saved_errno;
				return NULL;
			}
			return template;
		}
		if (errno != EEXIST)
			return NULL;
	}

	errno = EEXIST;
	return NULL;
}
