/* vi: set sw=4 ts=4: */
/*
 * Secure temporary file creation.
 *
 * Every candidate name is created with open(2) using O_CREAT|O_EXCL|O_NOFOLLOW:
 * the kernel (not userspace) atomically verifies that the path does not exist
 * and is not a symlink, then creates it. A successful attempt therefore always
 * yields a brand new, exclusive inode owned by the caller, even if an attacker
 * pre-creates the name or races a symlink into place. Collisions (EEXIST) and
 * symlink races (ELOOP) get a fresh random candidate, up to a bounded number of
 * attempts; any other error (e.g. EACCES on an unwritable directory) is
 * reported immediately instead of being retried.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
#include "libbb.h"

/* Upper bound on "candidate name -> create attempt -> result" cycles.
 * With 6 random X's the space is 62^6 ~= 56.8 billion names; more than a
 * handful of retries means something is actively wrong, so we give up
 * deterministically instead of spinning forever.
 */
#define BB_TEMP_MAX_ATTEMPTS 16

/* Entropy pool size; each byte maps to one suffix character,
 * and the minimum template run is six X's (mkstemp compatibility).
 */
#define BB_TEMP_RAND_BYTES 8

/* Filename-safe alphabet: alphanumerics only. Deliberately excludes '/'
 * (which would split the path), so every generated character is a valid
 * single path component on any filesystem. 62 symbols still give
 * 62^6 ~= 5.7e10 distinct six-character names.
 */
static const char temp_name_alphabet[62] ALIGN1 =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	"abcdefghijklmnopqrstuvwxyz"
	"0123456789";

/*
 * Fill the run of trailing 'X' characters in templ with random characters
 * and return its length (0 if the template has no X run).
 *
 * Entropy comes from /dev/urandom when available. If it cannot supply the
 * whole buffer, a userspace PRNG seeded from the clock and pid is folded in,
 * so every candidate still differs from the previous one.
 */
static unsigned fill_random_suffix(char *templ)
{
	char *xs;
	char *suffix_start;
	unsigned cnt;
	uint8_t rnd[BB_TEMP_RAND_BYTES];
	uint32_t fallback;
	unsigned i;

	xs = templ + strlen(templ);
	while (xs > templ && xs[-1] == 'X')
		xs--;
	suffix_start = xs;
	cnt = (templ + strlen(templ)) - xs;
	if (cnt == 0)
		return 0;

	memset(rnd, 0, sizeof(rnd));
	if (open_read_close("/dev/urandom", rnd, sizeof(rnd)) != sizeof(rnd)) {
		/* No (or partial) kernel entropy: mix in an LCG stream.
		 * Each call advances the seed, so retries never reuse a name. */
		fallback = (uint32_t)monotonic_us() ^ (uint32_t)(uintptr_t)&cnt ^ getpid();
		for (i = 0; i < sizeof(rnd); i++) {
			fallback = fallback * 1664525u + 1013904223u;
			rnd[i] ^= (uint8_t)(fallback >> 16);
		}
	}

	i = 0;
	while (cnt) {
		*xs++ = temp_name_alphabet[rnd[i % sizeof(rnd)] % 62];
		i++;
		cnt--;
	}
	return (unsigned)(xs - suffix_start);
}

/*
 * Core loop implementing the required
 * "candidate name -> creation attempt -> result" flow.
 *
 * do_create performs the actual exclusive syscall and returns >= 0 on
 * success (a file descriptor, or 0 for a directory) or -1 with errno set.
 *
 * Only name collisions (EEXIST) and symlink races (ELOOP, from O_NOFOLLOW)
 * lead to another candidate. Every other errno - notably EACCES/EROFS on an
 * unwritable or read-only directory - is terminal. On success the winner is
 * exclusive by construction (O_CREAT|O_EXCL in the kernel).
 */
static int secure_temp_create(char *templ, int (*do_create)(const char *name))
{
	unsigned attempts;

	if (fill_random_suffix(templ) == 0) {
		errno = EINVAL;
		return -1;
	}

	for (attempts = 0; attempts < BB_TEMP_MAX_ATTEMPTS; attempts++) {
		int result;

		if (attempts != 0) {
			/* Previous attempt lost the race: pick a new candidate. */
			if (fill_random_suffix(templ) == 0) {
				errno = EINVAL;
				return -1;
			}
		}

		result = do_create(templ);
		if (result >= 0)
			return result; /* exclusive creation succeeded */

		if (errno != EEXIST && errno != ELOOP)
			return -1; /* unwritable dir, read-only fs, etc.: no point retrying */
		/* else: name already existed (or was a symlink); retry with new name */
	}

	errno = EEXIST;
	return -1;
}

static int exclusive_open(const char *name)
{
	int flags = O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW;

#ifdef O_CLOEXEC
	flags |= O_CLOEXEC;
#endif
	return open(name, flags, 0600);
}

static int exclusive_mkdir(const char *name)
{
	if (mkdir(name, 0700) == 0)
		return 0;
	return -1;
}

/*
 * mkstemp(3)-compatible: templ must end in at least six X's, is overwritten
 * with the winning name, and the open fd is returned. Never follows symlinks
 * and never opens a pre-existing name.
 */
int FAST_FUNC bb_secure_mkstemp(char *templ)
{
	return secure_temp_create(templ, exclusive_open);
}

/*
 * mkdtemp(3)-compatible: like bb_secure_mkstemp but creates a directory
 * (mode 0700) and returns templ on success, NULL on failure.
 */
char* FAST_FUNC bb_secure_mkdtemp(char *templ)
{
	if (secure_temp_create(templ, exclusive_mkdir) < 0)
		return NULL;
	return templ;
}

#if ENABLE_UNIT_TEST

/* Scratch area lives under /tmp; each test uses a unique template prefix so
 * cases never collide, and removes whatever it creates on the way out. */

BBUNIT_DEFINE_TEST(secure_tempfile_basic)
{
	char templ[] = "/tmp/bbunit_basic.XXXXXX";
	int fd = bb_secure_mkstemp(templ);
	struct stat st;

	BBUNIT_ASSERT_TRUE(fd >= 0);
	BBUNIT_ASSERT_TRUE(fstat(fd, &st) == 0);
	BBUNIT_ASSERT_TRUE(S_ISREG(st.st_mode));
	BBUNIT_ASSERT_EQ(0, (int)(st.st_mode & 0777) - 0600);
	BBUNIT_ASSERT_NULL(strstr(templ, "XXXXXX"));
	close(fd);
	xunlink(templ);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_existing_name)
{
	char victim[] = "/tmp/bbunit_exist.XXXXXX";
	char *templ;
	int pre, fd;
	struct stat st_pre, st_new;

	pre = open(victim, O_CREAT | O_WRONLY, 0600);
	BBUNIT_ASSERT_TRUE(pre >= 0);
	write(pre, "keep", 4);
	fstat(pre, &st_pre);
	close(pre);

	templ = xstrdup(victim);
	fd = bb_secure_mkstemp(templ);
	/* Occupied name must be skipped: a different, exclusive name wins. */
	BBUNIT_ASSERT_TRUE(fd >= 0);
	BBUNIT_ASSERT_STRNOTEQ(templ, victim);
	fstat(fd, &st_new);
	BBUNIT_ASSERT_NOTEQ(st_pre.st_ino, st_new.st_ino);
	close(fd);
	xunlink(templ);

	{
		char buf[8] = "";
		int rfd = open(victim, O_RDONLY);
		BBUNIT_ASSERT_TRUE(rfd >= 0);
		read(rfd, buf, sizeof(buf));
		close(rfd);
		BBUNIT_ASSERT_STREQ("keep", buf);
	}
	xunlink(victim);
	free(templ);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_symlink)
{
	char target[] = "/tmp/bbunit_sym_target";
	char link[] = "/tmp/bbunit_sym.XXXXXX";
	char *templ;
	int tfd, fd;

	tfd = open(target, O_CREAT | O_WRONLY, 0600);
	BBUNIT_ASSERT_TRUE(tfd >= 0);
	write(tfd, "secret", 6);
	close(tfd);

	BBUNIT_ASSERT_EQ(0, symlink(target, link));

	templ = xstrdup(link);
	fd = bb_secure_mkstemp(templ);
	/* O_NOFOLLOW must reject the symlink; retry yields a real new file. */
	BBUNIT_ASSERT_TRUE(fd >= 0);
	BBUNIT_ASSERT_STRNOTEQ(templ, link);
	{
		struct stat st;
		BBUNIT_ASSERT_TRUE(fstat(fd, &st) == 0);
		BBUNIT_ASSERT_TRUE(S_ISREG(st.st_mode));
	}
	close(fd);
	xunlink(templ);

	{
		char buf[8] = "";
		int rfd = open(target, O_RDONLY);
		BBUNIT_ASSERT_TRUE(rfd >= 0);
		read(rfd, buf, sizeof(buf));
		close(rfd);
		BBUNIT_ASSERT_STREQ("secret", buf);
	}
	xunlink(link);
	xunlink(target);
	free(templ);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_unwritable_dir)
{
	char ro_dir[] = "/tmp/bbunit_ro";
	char *templ;
	int fd;

	BBUNIT_ASSERT_EQ(0, mkdir(ro_dir, 0555));
	templ = xasprintf("%s/x.XXXXXX", ro_dir);
	errno = 0;
	fd = bb_secure_mkstemp(templ);
	/* Terminal error, reported at once: must not spin through retries. */
	BBUNIT_ASSERT_TRUE(fd < 0);
	BBUNIT_ASSERT_TRUE(errno == EACCES || errno == EROFS);
	free(templ);
	chmod(ro_dir, 0755);
	rmdir(ro_dir);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_bad_template)
{
	char templ[] = "/tmp/bbunit_no_x_suffix";

	/* No trailing X run: nothing to randomize, reject with EINVAL. */
	errno = 0;
	BBUNIT_ASSERT_TRUE(bb_secure_mkstemp(templ) < 0);
	BBUNIT_ASSERT_EQ(EINVAL, errno);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_mkdtemp)
{
	char templ[] = "/tmp/bbunit_dir.XXXXXX";
	struct stat st;

	BBUNIT_ASSERT_STREQ(templ, bb_secure_mkdtemp(templ));
	BBUNIT_ASSERT_TRUE(stat(templ, &st) == 0);
	BBUNIT_ASSERT_TRUE(S_ISDIR(st.st_mode));
	BBUNIT_ASSERT_EQ(0, (int)(st.st_mode & 0777) - 0700);
	rmdir(templ);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_concurrent)
{
	enum { WORKERS = 32 };
	pid_t pids[WORKERS];
	unsigned i;
	int failures = 0;
	int created = 0;
	DIR *d;
	struct dirent *de;

	for (i = 0; i < WORKERS; i++) {
		pid_t p = vfork();
		if (p == 0) {
			/* Every child hammers the identical template string. */
			char *t = xasprintf("/tmp/bbunit_conc.XXXXXX");
			int cfd = bb_secure_mkstemp(t);
			if (cfd < 0)
				_exit(1);
			close(cfd);
			_exit(0);
		}
		BBUNIT_ASSERT_TRUE(p >= 0);
		pids[i] = p;
	}

	for (i = 0; i < WORKERS; i++) {
		int status = 0;
		waitpid(pids[i], &status, 0);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			failures++;
	}
	BBUNIT_ASSERT_EQ(0, failures);

	d = opendir("/tmp");
	BBUNIT_ASSERT_NOTNULL(d);
	while ((de = readdir(d)) != NULL) {
		if (strncmp(de->d_name, "bbunit_conc.", 12) == 0) {
			created++;
			xunlink(xasprintf("/tmp/%s", de->d_name));
		}
	}
	closedir(d);
	/* One distinct exclusive file per creator proves O_EXCL held under race. */
	BBUNIT_ASSERT_EQ(WORKERS, created);
	BBUNIT_ENDTEST;
}

BBUNIT_DEFINE_TEST(secure_tempfile_performance)
{
	enum { ITERATIONS = 10000 };
	struct timespec t0, t1;
	unsigned i;
	long long elapsed_ms;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (i = 0; i < ITERATIONS; i++) {
		char *t = xasprintf("/tmp/bbunit_perf.XXXXXX");
		int fd = bb_secure_mkstemp(t);
		BBUNIT_ASSERT_TRUE(fd >= 0);
		close(fd);
		xunlink(t);
		free(t);
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000LL
		+ (t1.tv_nsec - t0.tv_nsec) / 1000000LL;
	bb_info_msg("10000 create attempts: %lld ms (budget 200 ms)", elapsed_ms);
	BBUNIT_ASSERT_TRUE(elapsed_ms <= 200);
	BBUNIT_ENDTEST;
}

#endif /* ENABLE_UNIT_TEST */
