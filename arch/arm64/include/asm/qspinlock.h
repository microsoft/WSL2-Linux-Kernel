/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __ASM_QSPINLOCK_H
#define __ASM_QSPINLOCK_H

#include <linux/atomic.h>
#include <linux/jump_label.h>
#include <asm-generic/qspinlock_types.h>
#include <asm/vdso/processor.h>

#ifdef CONFIG_PARAVIRT
DECLARE_STATIC_KEY_FALSE(virt_spin_lock_key);

#define virt_spin_lock virt_spin_lock
static inline bool virt_spin_lock(struct qspinlock *lock)
{
	int val;

	if (!static_branch_likely(&virt_spin_lock_key))
		return false;

	/* Avoid queue-head blocking when the host deschedules a vCPU. */
	for (;;) {
		val = atomic_read(&lock->val);
		if (!val && atomic_try_cmpxchg_acquire(&lock->val, &val,
						     _Q_LOCKED_VAL))
			return true;
		cpu_relax();
	}
}
#endif

#include <asm-generic/qspinlock.h>

#endif /* __ASM_QSPINLOCK_H */
