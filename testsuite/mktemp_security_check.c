/*
 * Standalone boundary and performance checks for libbb/temp_dir_check.c.
 *
 * This file is built by testsuite/mktemp.tests and is not part of BusyBox.
 */

#include "libbb.h"

#include <sys/wait.h>

static unsigned int test_failures;

#define CHECK(condition) do { \
	if (condition) { \
		printf("PASS: %s\n", #condition); \
	} else { \
		test_failures++; \
		printf("FAIL: %s (errno=%d %s)\n", #condition, errno, \
			strerror(errno)); \
	} \
} while (0)

static void build_path(char *buffer, size_t size, const char *work,
		const char *name)
{
	snprintf(buffer, size, "%s/%s", work, name);
}

static int make_sticky_dir(const char *path)
{
	if (mkdir(path, 0777) != 0 && errno != EEXIST)
		return -1;
	return chmod(path, BB_TEMP_DIR_REQUIRED_MODE);
}

static int replace_replacer(const char *work)
{
	char stress[PATH_MAX];
	char old_path[PATH_MAX];
	char new_path[PATH_MAX];
	int iteration;

	build_path(stress, sizeof(stress), work, "stress");
	build_path(old_path, sizeof(old_path), work, "stress.old");
	build_path(new_path, sizeof(new_path), work, "stress.new");

	for (iteration = 0; iteration < 120; iteration++) {
		rmdir(old_path);
		if (mkdir(new_path, 0777) != 0 && errno != EEXIST)
			_exit(2);
		if (chmod(new_path, BB_TEMP_DIR_REQUIRED_MODE) != 0)
			_exit(3);
		if (rename(stress, old_path) != 0)
			_exit(4);
		if (rename(new_path, stress) != 0)
			_exit(5);
		usleep(1000);
	}
	_exit(0);
}

static void test_basic_fields(const char *work)
{
	char path[PATH_MAX];
	struct bb_temp_dir_check check;

	build_path(path, sizeof(path), work, "valid");
	CHECK(make_sticky_dir(path) == 0);

	memset(&check, 0, sizeof(check));
	check.directory = path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();

	CHECK(bb_temp_dir_check(&check) == 0);
	CHECK(check.actual_mode == BB_TEMP_DIR_REQUIRED_MODE);
	CHECK(check.owner == geteuid());
	CHECK(check.dirfd == -1);

	CHECK(bb_temp_dir_open_checked(&check) == 0);
	CHECK(check.dirfd >= 0);
	CHECK(bb_temp_dir_is_unchanged(&check) == 0);

	{
		char template[] = "dirXXXXXX";
		struct stat st;

		CHECK(bb_mkdtemp_at(check.dirfd, template) == template);
		CHECK(fstatat(check.dirfd, template, &st, 0) == 0);
		CHECK(S_ISDIR(st.st_mode));
		CHECK((st.st_mode & 0777) == 0700);
		CHECK(unlinkat(check.dirfd, template, AT_REMOVEDIR) == 0);
	}

	close(check.dirfd);
}

static void test_missing_sticky(const char *work)
{
	char path[PATH_MAX];
	struct bb_temp_dir_check check;

	build_path(path, sizeof(path), work, "no-sticky");
	CHECK(mkdir(path, 0777) == 0);
	CHECK(chmod(path, 0777) == 0);

	memset(&check, 0, sizeof(check));
	check.directory = path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();

	CHECK(bb_temp_dir_check(&check) == -1);
	CHECK(errno == EPERM);
	CHECK(check.actual_mode == 0777);
	CHECK(check.owner == geteuid());
	CHECK(bb_temp_dir_open_checked(&check) == -1);
	CHECK(errno == EPERM);
}

static void test_owner_mismatch(const char *work)
{
	char path[PATH_MAX];
	struct bb_temp_dir_check check;
	uid_t wrong_owner;

	build_path(path, sizeof(path), work, "owner-mismatch");
	CHECK(make_sticky_dir(path) == 0);

	wrong_owner = (geteuid() == 0 ? 65534 : 0);
	memset(&check, 0, sizeof(check));
	check.directory = path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = wrong_owner;

	CHECK(bb_temp_dir_check(&check) == -1);
	CHECK(errno == EPERM);
	CHECK(check.owner == geteuid());

	if (chown(path, 65534, (gid_t)-1) == 0) {
		memset(&check, 0, sizeof(check));
		check.directory = path;
		check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
		check.expected_owner = geteuid();
		CHECK(bb_temp_dir_check(&check) == -1);
		CHECK(errno == EPERM);
	}
}

static void test_extra_mode_bits(const char *work)
{
	char path[PATH_MAX];
	struct bb_temp_dir_check check;

	build_path(path, sizeof(path), work, "extra-mode-bits");
	CHECK(mkdir(path, 0777) == 0);
	CHECK(chmod(path, 03777) == 0);

	memset(&check, 0, sizeof(check));
	check.directory = path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();

	CHECK(bb_temp_dir_check(&check) == -1);
	CHECK(errno == EPERM);
	CHECK(check.actual_mode == 03777);
}

static void test_symlink(const char *work)
{
	char real_path[PATH_MAX];
	char link_path[PATH_MAX];
	struct stat link_stat;
	struct bb_temp_dir_check check;

	build_path(real_path, sizeof(real_path), work, "symlink-real");
	build_path(link_path, sizeof(link_path), work, "symlink-link");
	CHECK(make_sticky_dir(real_path) == 0);
	CHECK(symlink(real_path, link_path) == 0);
	CHECK(lstat(link_path, &link_stat) == 0);
	CHECK(S_ISLNK(link_stat.st_mode));

	memset(&check, 0, sizeof(check));
	check.directory = link_path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();

	CHECK(bb_temp_dir_check(&check) == -1);
	CHECK(errno == ENOTDIR);
	CHECK(bb_temp_dir_open_checked(&check) == -1);
	CHECK(errno == ELOOP || errno == ENOTDIR);
}

static void test_deterministic_replacement(const char *work)
{
	char race_path[PATH_MAX];
	char saved_path[PATH_MAX];
	char fresh_path[PATH_MAX];
	struct bb_temp_dir_check check;
	char template[] = "raceXXXXXX";
	int fd;

	build_path(race_path, sizeof(race_path), work, "replace-race");
	build_path(saved_path, sizeof(saved_path), work, "replace-saved");
	build_path(fresh_path, sizeof(fresh_path), work, "replace-fresh");
	CHECK(make_sticky_dir(race_path) == 0);

	memset(&check, 0, sizeof(check));
	check.directory = race_path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();
	CHECK(bb_temp_dir_open_checked(&check) == 0);

	CHECK(mkdir(fresh_path, 0777) == 0);
	CHECK(chmod(fresh_path, BB_TEMP_DIR_REQUIRED_MODE) == 0);
	CHECK(rename(race_path, saved_path) == 0);
	CHECK(rename(fresh_path, race_path) == 0);

	CHECK(bb_temp_dir_is_unchanged(&check) == -1);
	CHECK(errno == ESTALE);

	fd = bb_mkstemp_at(check.dirfd, template);
	CHECK(fd >= 0);
	CHECK(bb_temp_dir_is_unchanged(&check) == -1);
	CHECK(unlinkat(check.dirfd, template, 0) == 0);
	close(fd);
	close(check.dirfd);
}

static void test_concurrent_replacement(const char *work)
{
	char stress_path[PATH_MAX];
	pid_t child;
	int status;
	unsigned int checks;
	unsigned int creates = 0;
	unsigned int unchanged = 0;
	unsigned int replaced = 0;

	build_path(stress_path, sizeof(stress_path), work, "stress");
	CHECK(make_sticky_dir(stress_path) == 0);

	child = fork();
	if (child < 0) {
		test_failures++;
		printf("FAIL: fork replacer: errno=%d %s\n", errno, strerror(errno));
		return;
	}
	if (child == 0)
		replace_replacer(work);

	for (checks = 0; checks < 20000; checks++) {
		struct bb_temp_dir_check check;

		memset(&check, 0, sizeof(check));
		check.directory = stress_path;
		check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
		check.expected_owner = geteuid();

		if (bb_temp_dir_check(&check) != 0)
			continue;

		if ((checks % 20) != 0)
			continue;

		if (bb_temp_dir_open_checked(&check) != 0)
			continue;

		{
			char template[] = "concurrentXXXXXX";
			int fd = bb_mkstemp_at(check.dirfd, template);

			if (fd >= 0) {
				creates++;
				if (bb_temp_dir_is_unchanged(&check) == 0) {
					unchanged++;
					unlinkat(check.dirfd, template, 0);
				} else {
					replaced++;
					unlinkat(check.dirfd, template, 0);
				}
				close(fd);
			}
		}
		close(check.dirfd);
	}

	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	printf("CONCURRENT: checks=20000 creates=%u unchanged=%u "
		"replacement_detected=%u\n", creates, unchanged, replaced);
}

static void test_performance(const char *work)
{
	char path[PATH_MAX];
	struct bb_temp_dir_check check;
	struct timespec start;
	struct timespec finish;
	double elapsed_ms;
	unsigned int iteration;

	build_path(path, sizeof(path), work, "bench");
	CHECK(make_sticky_dir(path) == 0);

	memset(&check, 0, sizeof(check));
	check.directory = path;
	check.expected_mode = BB_TEMP_DIR_REQUIRED_MODE;
	check.expected_owner = geteuid();

	for (iteration = 0; iteration < 1000; iteration++)
		bb_temp_dir_check(&check);

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (iteration = 0; iteration < 10000; iteration++) {
		if (bb_temp_dir_check(&check) != 0) {
			CHECK(0);
			break;
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &finish);

	elapsed_ms = (finish.tv_sec - start.tv_sec) * 1000.0 +
		(finish.tv_nsec - start.tv_nsec) / 1000000.0;
	printf("BENCHMARK: directory_checks=10000 elapsed_ms=%.3f "
		"limit_ms=100\n", elapsed_ms);
	CHECK(elapsed_ms < 100.0);
}

int main(int argc, char **argv)
{
	const char *work = argc > 1 ? argv[1] :
		"/tmp/busybox-mktemp-security-check";

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("mktemp security checker: work=%s uid=%u\n", work, geteuid());

	if (mkdir(work, 0755) != 0 && errno != EEXIST) {
		perror("mkdir work");
		return 2;
	}

	test_basic_fields(work);
	test_missing_sticky(work);
	test_extra_mode_bits(work);
	test_owner_mismatch(work);
	test_symlink(work);
	test_deterministic_replacement(work);
	test_concurrent_replacement(work);
	test_performance(work);

	if (test_failures != 0) {
		printf("FAILED: %u check(s)\n", test_failures);
		return 1;
	}
	printf("ALL_SECURITY_CHECK_TESTS_PASSED\n");
	return 0;
}
