// Mach memory entries (named memory objects) shared between processes: each is a backing
// file in /.ikernel-shm/mem-<id> whose metadata sits in the shared arena.
//
// Mutable entries (MAP_MEM_VM_SHARE / NAMED_CREATE) are mapped MAP_SHARED so writes are
// visible across processes. Immutable CoW snapshot entries (MAP_MEM_VM_COPY / large
// mach_vm_copy) are always mapped MAP_PRIVATE, and write-protected in the local process
// until a write occurs (on_write_fault / prepare_write), allowing repeated mach_vm_copy +
// make_entry(VM_COPY) handoffs (e.g. lsd's 11.5 MiB CSStore) to run zero-copy.
#pragma once
#include <cstdint>

namespace idroid::memobj {

// Creates the shared table (first process, before any fork).
void init();

// mach_make_memory_entry_64. *size in/out; returns a kern_return_t and the new entry's
// send right name in *name.
int make_entry(uint64_t* size, uint64_t offset, uint32_t permission, uint32_t parent, uint32_t* name);

// A port naming entry `index` is gone (its last send right was released).
void port_gone(uint64_t index);

// mach_vm_map of a memory entry (by its index, the kobject data). Returns a kern_return_t.
int map_entry(uint64_t index, uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags,
              uint64_t offset, bool copy, int cur_prot);

// mach_vm_remap within this task: maps the pages at src again at *addr (file-backed
// ranges map the same file; others are copied). Returns a kern_return_t.
int remap(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src, bool copy,
          int* cur, int* max);

// mach_vm_copy within this task: uses zero-copy CoW for large page-aligned non-overlapping
// copies into a single private mapping, falling back to memmove otherwise. Returns a kern_return_t.
int vm_copy(uint64_t src, uint64_t size, uint64_t dst);

// Async-signal-safe SIGSEGV (SEGV_ACCERR) handler hook: if `addr` lies in a write-protected
// CoW snapshot range whose logical protection includes PROT_WRITE, restores writable
// protection (letting Linux MAP_PRIVATE CoW duplicate only touched pages) and returns true.
bool on_write_fault(uint64_t addr);

// Unprotects any write-protected CoW snapshot range overlapping [addr, addr + len) before
// host kernel syscalls (read/pread/recv/madvise) write into it. Returns true if any range
// was unprotected.
bool prepare_write(uint64_t addr, uint64_t len);

// Keeps the per-process VMA cache in sync with unmaps, overwrites, mprotect, fork, and exec.
void on_unmap(uint64_t addr, uint64_t len);
void on_protect(uint64_t addr, uint64_t len, int new_prot);
void reset_local();
void reset_lock_after_fork();

// Returns the logical guest protection for `addr` (restoring PROT_WRITE if `addr` is
// temporarily write-protected for CoW). O(1) fast exit when no CoW mappings exist.
int logical_prot(uint64_t addr, int host_prot);

}  // namespace idroid::memobj
