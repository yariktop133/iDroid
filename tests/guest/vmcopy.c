// A large mach_vm_copy must write into the shared file mapping used by IconServices.
// Check a fully shared destination and a shared mapping between two private regions.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern kern_return_t mach_vm_copy(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t);

static int check_copy(int fd, const void* src, size_t size, int split) {
  int private_flags = MAP_PRIVATE | MAP_ANON;
  void* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (dst == MAP_FAILED) return 1;
  size_t start = split ? size / 4 : 0;
  size_t shared_size = split ? size / 2 : size;
  void* shared = mmap((char*)dst + start, shared_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_FIXED, fd, 0);
  void* alias = mmap(NULL, shared_size, PROT_READ, MAP_SHARED, fd, 0);
  int bad = shared == MAP_FAILED || alias == MAP_FAILED;
  if (!bad) {
    kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                   size, (mach_vm_address_t)dst);
    bad = kr != KERN_SUCCESS || memcmp(dst, src, size) ||
          memcmp(alias, (const char*)src + start, shared_size);
  }
  if (alias != MAP_FAILED) munmap(alias, shared_size);
  munmap(dst, size);
  return bad;
}

int main(void) {
  const size_t size = 256 * 1024;
  const int private_flags = MAP_PRIVATE | MAP_ANON;
  void* src = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (src == MAP_FAILED) return 1;
  char file[] = "/tmp/idroid-vmcopy.XXXXXX";
  int fd = mkstemp(file);
  if (fd < 0) return 1;
  unlink(file);
  if (ftruncate(fd, size) < 0) return 1;

  memset(src, 0x53, size);
  int shared = check_copy(fd, src, size, 0);
  // Copy to a private destination so that ikernel can use its existing snapshot path.
  void* snapshot = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (snapshot == MAP_FAILED || mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                             size, (mach_vm_address_t)snapshot)) return 1;
  memset(src, 0x6a, size);
  if (ftruncate(fd, 0) < 0 || ftruncate(fd, size) < 0) return 1;
  int split = check_copy(fd, snapshot, size, 1);
  int isolated = ((const unsigned char*)snapshot)[0] == 0x53;
  close(fd);
  munmap(snapshot, size);
  munmap(src, size);
  printf("shared file: %s\nsplit destination: %s\nprivate snapshot isolated: %s\n",
         shared ? "FAIL" : "ok", split ? "FAIL" : "ok", isolated ? "ok" : "FAIL");
  int bad = shared || split || !isolated;
  puts(bad ? "FAILED" : "done");
  return bad;
}
