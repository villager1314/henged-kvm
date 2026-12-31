// SPDX-License-Identifier: GPL-2.0
/* Sparse-Henge EL1 experiment. Both guest windows use private 48-bit roots.
 * The VM mutex serializes all mapping changes, and the root is detached and
 * locally invalidated before any C handler runs. Never change init_mm or a
 * QEMU PTE. No guest RAM frame is ever executable in the window.
 */
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/pgtable-hwdef.h>
#include <asm/pgtable-prot.h>
#include "el1.h"
#include "gki.h"
#if defined(SH_QRD8450_510) && defined(SH_GKI)
#include <linux/irq_work.h>

/* One pending interrupt per physical CPU. A runner can move between
 * entries, so a single work item per vCPU could kick the wrong CPU. */
static struct irq_work sh_kicks[NR_CPUS];

static void sh_kick_irq(struct irq_work *work)
{
	/* The IRQ itself breaks the window. No VM or task reference. */
}

void sh_kicks_init(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		init_irq_work(&sh_kicks[cpu], sh_kick_irq);
}

void sh_kicks_sync(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		irq_work_sync(&sh_kicks[cpu]);
}
#endif
#ifdef SH_GHOST_LEAF
#include "execute.h"
#endif

#define SH_ALLOC (GFP_KERNEL_ACCOUNT | __GFP_ZERO)
#define SH_ADDR  0x0000fffffffff000ULL
#define SH_ATTR  (PTE_TYPE_PAGE | PTE_AF | PTE_SHARED | PTE_NG | PTE_ATTRINDX(MT_NORMAL))
#define SH_DATA  (SH_ATTR | PTE_PXN | PTE_UXN)
#define SH_CODE  (SH_ATTR | PTE_RDONLY | PTE_UXN)

/* Originals survive installation. A marker is always decoded from the
 * immutable snapshot, never from memory concurrently writable by a VMM. */
struct sh_frame {
	struct page *ram;
	u32 *original, *clone;
	struct hlist_head aliases;
	struct hlist_node executable;
	bool dirty, lower, native_zva;
#ifdef SH_GHOST_LEAF
	bool table_seen, dormant;
	u64 table_epoch, l3_parent; /* observed descriptor IPA only, no retained pointer */
#endif
#ifdef SH_GHOST_AUDIT
	u64 gpt_epoch, gpt_gfn; /* ~0ULL if distinct pinned GFNs share this page */
#endif
};

/* Only executable copies and writable aliases need reverse mappings.
 * Read-only data views point directly at the pinned RAM and can coexist
 * with either. With a clone present every binding is executable, otherwise
 * every binding is writable. Only the VM mutex holder edits these lists. */
struct sh_binding {
	struct hlist_node link;
	struct sh_frame *frame;
	struct sh_view *view;
	u64 *pte;
	unsigned long vpn;
	bool readable; /* same-view SH_LOAD resolved to this exact execution frame */
};

static void sh_unbind(struct sh_view *v, unsigned long vpn)
{
	struct sh_binding *b = xa_erase(&v->bindings, vpn);

	if (b) {
		*b->pte = 0;
		hlist_del(&b->link);
		if (b->frame->clone && hlist_empty(&b->frame->aliases))
			hlist_del_init(&b->frame->executable);
		kfree(b);
	}
}

/* No sleeping or waiting for the remote task under window_lock. The
 * first request sends the IPI. Further requests share the same exit. */
static void sh_request_exit(struct sh_runner *r, unsigned int reason)
{
	unsigned int old = r->requests;

	if (!r->task)
		return;
	smp_store_release(&r->requests, old | reason);
	if (!old) {
#if defined(SH_QRD8450_510) && defined(SH_GKI)
		/* Migration is disabled until detach. A pending work item
		 * on this CPU already supplies the required interrupt. */
		int cpu = task_cpu(r->task);

		if (cpu != raw_smp_processor_id())
			irq_work_queue_on(&sh_kicks[cpu], cpu);
#else
		kick_process(r->task);
#endif
	}
}

void sh_el1_kick(struct sh_el1 *e, unsigned int id)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&e->window_lock, flags);
	sh_request_exit(&e->runners[id], SH_REQ_IRQ);
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
}

/* Either the VM mutex or a stale notifier blocks new entries. A running
 * vCPU drops its active reference before reacquiring the VM mutex. */
void sh_el1_drain(struct sh_el1 *e)
{
	unsigned long flags;
	unsigned int i;
#ifdef SH_TIMING
	u64 start;
#endif

	if (!e || !smp_load_acquire(&e->active))
		return;
#ifdef SH_TIMING
	start = ktime_get_ns();
#endif
	raw_spin_lock_irqsave(&e->window_lock, flags);
	for (i = 0; i < SH_MAX_VCPUS; ++i)
		sh_request_exit(&e->runners[i], SH_REQ_DRAIN);
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	wait_event(e->idle, !smp_load_acquire(&e->active));
#ifdef SH_TIMING
	atomic64_add(ktime_get_ns() - start, &e->drain_ns);
	atomic64_inc(&e->drains);
#endif
}

/* Snapshot bounded by the number of roots, independent of guest RAM size.
 * Only completed allocations count. The original snapshot and its executable
 * copy each occupy one page. Neither is the pinned page owned by the VMM. */
void sh_el1_snapshot(struct sh_el1 *e, struct sh_vm_stats *out)
{
	unsigned int cpu, i;
	unsigned long flags;

	if (!e)
		return;
	raw_spin_lock_irqsave(&e->window_lock, flags);
	out->el1_notifier_calls = e->notifier_calls;
	out->el1_notifier_hits = e->notifier_hits;
	out->el1_notifier_stale = e->notifier_stale;
	out->el1_notifier_clear = e->notifier_clear;
	out->el1_notifier_unmap = e->notifier_unmap;
	out->el1_notifier_protect = e->notifier_protect;
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	out->el1_pin_stale = e->pin_stale;
	out->el1_pin_retries = e->pin_retries;
#ifdef SH_GHOST_AUDIT
	out->el1_gpt_verified = e->gpt_verified;
	out->el1_gpt_alias = e->gpt_alias;
	out->el1_gpt_mismatch = e->gpt_mismatch;
	out->el1_gpt_epochs = e->gpt_epoch - 1;
	out->el1_gpt_stale = e->gpt_stale;
#ifdef SH_GHOST_LEAF
	out->el1_gpt_published = e->gpt_published;
	out->el1_gpt_retries = e->gpt_retries;
	out->el1_gpt_tables = e->gpt_tables;
	out->el1_gpt_desc_reads = e->gpt_desc_reads;
	out->el1_gpt_table_aliases = e->gpt_table_aliases;
	out->el1_gpt_dormant = e->gpt_dormant;
	out->el1_gpt_rearmed = e->gpt_rearmed;
	out->el1_gpt_dormant_writes = e->gpt_dormant_writes;
	out->el1_gpt_reprotected = e->gpt_reprotected;
	out->el1_gpt_str = e->gpt_str;
	out->el1_gpt_native = e->gpt_native;
	out->el1_gpt_stlr = e->gpt_stlr;
	out->el1_gpt_stlr_small = e->gpt_stlr_small;
	out->el1_gpt_cas32 = e->gpt_cas32;
	out->el1_gpt_sub32 = e->gpt_sub32;
	out->el1_gpt_swap = e->gpt_swap;
	out->el1_gpt_cas = e->gpt_cas;
	out->el1_gpt_failed = e->gpt_failed;
	out->el1_gpt_zva = e->gpt_zva;
#endif
#endif
	out->el1_pinned_pages = e->pins;
	out->el1_ghost_pages = 2 * e->clones;
	out->el1_pt_pages = 0;
	for (cpu = 0; cpu < SH_MAX_VCPUS; ++cpu) {
		const struct sh_window *w = e->windows[cpu];

		if (w)
			for (i = 0; i < SH_VIEWS; ++i)
				out->el1_pt_pages += w->views[i].tables;
	}
#ifdef SH_TIMING
	out->el1_drains = atomic64_read(&e->drains);
	out->el1_drain_ns = atomic64_read(&e->drain_ns);
#endif
}

static void sh_revoke_aliases(struct sh_el1 *e, struct sh_frame *f)
{
	struct sh_binding *b;
	struct hlist_node *next;

	if (hlist_empty(&f->aliases))
		return;
	sh_el1_drain(e);
	hlist_for_each_entry_safe(b, next, &f->aliases, link)
		sh_unbind(b->view, b->vpn);
}

/* The VM mutex prevents new writable bindings. A dirty bit is set on
 * installation, before the first native store. Drain before removing the
 * first live writable PTE, then revoke all views of its backing page,
 * including those reached through a second GFN. Keep executable clones,
 * read-only PTEs and the host page's independent dirty state intact. */
void sh_el1_reprotect(struct sh_el1 *e, unsigned long first, u64 bits)
{
	unsigned long index;
	struct sh_frame *f;

	if (!e || !bits)
		return;
	/* INITIALLY_SET can describe an almost entirely unpopulated slot. */
	xa_for_each_range(&e->frames, index, f, first + __ffs64(bits), first + __fls(bits)) {
		if ((bits & BIT_ULL(index - first)) && !f->clone)
			sh_revoke_aliases(e, f);
	}
}

static int sh_bind(struct sh_el1 *e, struct sh_view *v, struct sh_frame *f, u64 va, u64 *pte)
{
#ifdef SH_TIMING
	u64 start = ktime_get_ns();
#endif
	struct sh_binding *b = kmalloc(sizeof(*b), GFP_KERNEL_ACCOUNT);
	int ret;

	if (!b)
		return -ENOMEM;
	b->frame = f;
	b->view = v;
	b->pte = pte;
	b->vpn = va >> PAGE_SHIFT;
	b->readable = false;
	sh_unbind(v, b->vpn);
	ret = xa_insert(&v->bindings, b->vpn, b, GFP_KERNEL_ACCOUNT);
	if (ret) {
		kfree(b);
		return ret;
	}
	if (f->clone && hlist_empty(&f->aliases))
		hlist_add_head(&f->executable, &e->executable);
	hlist_add_head(&b->link, &f->aliases);
#ifdef SH_TIMING
	v->owner->cpu->stats.el1_bind_ns += ktime_get_ns() - start;
#endif
	return 0;
}

static u64 *sh_leaf(struct sh_view *v, u64 va)
{
	u64 *table = va >= SH_UPPER_BASE ? v->upper : v->root;
	int shift;

	if (va >= SH_UPPER_BASE)
		v->high = true;
	for (shift = SH_VA_BITS - 9; shift >= 21; shift -= 9) {
		u64 *desc = table + ((va >> shift) & 511);

		if (!*desc) {
			unsigned long page = __get_free_page(SH_ALLOC);

			if (!page)
				return NULL;
			*desc = virt_to_phys((void *)page) | 3;
			v->tables++;
		}
		table = phys_to_virt(*desc & SH_ADDR);
	}
	return table + ((va >> 12) & 511);
}

/* A single guest block can supply many disjoint shadow PTEs. The guest
 * descriptor may already be zero at TLBI, so retain provenance at fill
 * time, including walk-cache hits. Collisions only cause extra evictions.
 * No allocation, guest pointer or ownership inference is involved. */
static void sh_note_block(struct sh_view *v, u64 va, unsigned int level)
{
	if (level == 1)
		v->l1_blocks |= BIT_ULL((va >> 30) & 63);
	else if (level == 2)
		v->l2_blocks[(va >> 27) & 7] |= BIT_ULL((va >> 21) & 63);
}

static void sh_clear_view(struct sh_window *w, struct sh_view *v);

/* All affected views are detached. Revoke a VA regardless of its ASID and
 * intersect the empty ranges so a vector shortcut can never skip a
 * translation in an inactive view. Do not allocate a missing table. */
static unsigned int sh_unmap_view(struct sh_view *v, u64 va, unsigned int first,
				  unsigned int end)
{
	u64 *table = va >= SH_UPPER_BASE ? v->upper : v->root;
	int shift;

	for (shift = SH_VA_BITS - 9; shift >= 21; shift -= 9) {
		u64 desc = table[(va >> shift) & 511];

		if (!desc)
			return end;
		table = phys_to_virt(desc & SH_ADDR);
	}
	if (v->l2_blocks[(va >> 27) & 7] & BIT_ULL((va >> 21) & 63)) {
		/* L2: all 512 slices reside in this one shadow leaf table. */
		u64 base = (va >> PAGE_SHIFT) & ~511ULL;
		unsigned int i;

		for (i = 0; i < 512; i++) {
			if (!table[i])
				continue;
			table[i] = 0;
			sh_unbind(v, base + i);
		}
		return end;
	}
	if (table[first]) {
		table[first] = 0;
		sh_unbind(v, va >> PAGE_SHIFT);
	}
	while (++first < end && !table[first])
		;
	return first;
}

void sh_shadow_unmap(const struct sh_vm *vm, struct sh_cpu *cpu, u64 operand, bool broadcast)
{
	struct sh_el1 *e = vm->el1;
	u64 vpn = operand & GENMASK_ULL(SH_TLBI_VPN_BITS - 1, 0);
	u64 va = (u64)sign_extend64(vpn, SH_TLBI_VPN_BITS - 1) << PAGE_SHIFT;
	unsigned int first = vpn & 511, i, id;
	/* Only a single-vCPU VM uses an empty-range hint in the gate. */
	unsigned int end = vm->nr_vcpus == 1 ? 512 : first + 1;

	if (!sh_guest_va(va))
		return;
	if (broadcast && vm->nr_vcpus > 1)
		sh_el1_drain(e);
	for (id = 0; id < SH_MAX_VCPUS; id++) {
		struct sh_window *w = e->windows[id];

		if (!w || (!broadcast && id != cpu->id))
			continue;
		for (i = 0; i < SH_VIEWS; ++i) {
			struct sh_view *v = &w->views[i];

			if (!v->valid)
				continue;
			if (v->l1_blocks & BIT_ULL((va >> 30) & 63)) {
				/* L1 can span 512 leaf tables. Drop this view, not the
				 * VM: a VA invalidation cannot retire guest table pages. */
				if (v == w->view) {
					w->entry_hint = 0;
					w->view = NULL;
				}
				sh_clear_view(w, v);
				continue;
			}
			end = sh_unmap_view(v, va, first, end);
		}
		/* Another vCPU could fill this range during a vector shortcut. */
		if (vm->nr_vcpus == 1) {
			w->literals->tlbi_first = vpn;
			w->literals->tlbi_end = vpn + (end - first);
			w->entry_hint = BIT_ULL(SH_TLBI_VALID);
		}
	}
}

/* Recurse only through table descriptors, never through leaf PTEs.
 * Keep the gate's L1 slot and its parent, not the whole first 512 GiB. */
static void sh_zap_level(struct sh_view *v, u64 *table, unsigned int shift, bool keep_gate)
{
	unsigned int i;

	for (i = 0; i < 512; i++) {
		bool keep = keep_gate && i == ((SH_GATE_VA >> shift) & 511);
		u64 *child;

		if (!table[i] || (keep && shift == 30))
			continue;
		child = phys_to_virt(table[i] & SH_ADDR);
		if (shift > 21)
			sh_zap_level(v, child, shift - 9, keep);
		if (!keep) {
			table[i] = 0;
			free_page((unsigned long)child);
			v->tables--;
		}
	}
}

static void sh_drop_clone(struct sh_el1 *e, struct sh_frame *f)
{
	if (f->clone && f->original)
		e->clones--;
	free_page((unsigned long)f->clone);
	free_page((unsigned long)f->original);
	f->clone = NULL;
	f->original = NULL;
}

static void sh_clear_view(struct sh_window *w, struct sh_view *v)
{
	struct sh_binding *b;
	unsigned long idx;
#ifdef SH_TIMING
	u64 start;
#endif

	if (!v->valid)
		return;
#ifdef SH_TIMING
	start = ktime_get_ns();
	w->cpu->stats.el1_view_clears++;
#endif
	xa_for_each(&v->bindings, idx, b) {
#ifdef SH_TIMING
		w->cpu->stats.el1_view_unbinds++;
#endif
		sh_unbind(v, idx);
		cond_resched();
	}
	xa_destroy(&v->bindings);
	sh_zap_level(v, v->root, SH_VA_BITS - 9, true);
	if (v->high)
		sh_zap_level(v, v->upper, SH_VA_BITS - 9, false);
	v->high = false;
	v->l1_blocks = 0;
	memset(v->l2_blocks, 0, sizeof(v->l2_blocks));
	v->valid = false;
#ifdef SH_TIMING
	w->cpu->stats.el1_view_clear_ns += ktime_get_ns() - start;
#endif
}

/* Only called with this vCPU detached. A software-PAN guest switches
 * back to a common kernel view between short-lived TTBR pairs. Prefer a
 * free slot, then the least recently selected view. Counter wrap affects
 * replacement order only. The lookup key includes translation controls. */
void sh_select_view(struct sh_window *e, const struct sh_cpu *cpu, bool lower)
{
	struct sh_view *v, *victim = e->views;
	unsigned int i;

	e->entry_hint = 0;
	for (i = 0; i < SH_VIEWS; ++i) {
		v = &e->views[i];
		if (sh_view_matches(v, cpu, lower)) {
#ifdef SH_TIMING
			e->cpu->stats.el1_view_hits++;
#endif
			v->last_used = ++e->view_clock;
			e->view = v;
			return;
		}
		if (victim->valid && (!v->valid || v->last_used < victim->last_used))
			victim = v;
	}
	v = victim;
#ifdef SH_TIMING
	e->cpu->stats.el1_view_misses++;
	e->cpu->stats.el1_view_evictions += v->valid;
#endif
	sh_clear_view(e, v);
	v->ttbr0 = cpu->sys.ttbr0;
	v->ttbr1 = cpu->sys.ttbr1;
	v->tcr = cpu->sys.tcr;
	v->sctlr = cpu->sys.sctlr;
	v->mair = cpu->sys.mair;
	v->lower = lower;
	v->last_used = ++e->view_clock;
	v->valid = true;
	e->view = v;
}

/* ID_AA64MMFR0_EL1.ASIDBits advertises eight bits. The ASID is held in
 * bits 55:48 even when the guest sets TCR.AS. A1 selects which TTBR
 * provides it for BOTH halves. TCR changes reset every saved view.
 * Invalidate both privilege levels and all matching TTBR pairs, including
 * any global entries in those views. VA invalidations still cover every
 * ASID. The common handler has already flushed the software walk caches.
 *
 * All selection and unbinding is serialized by the VM mutex. No running
 * peer changes its TTBRs locally. Drain before the first remote active
 * view is touched. Inactive views cannot become active under this lock. */
void sh_shadow_asid(const struct sh_vm *vm, struct sh_cpu *cpu, u64 operand, bool broadcast)
{
	struct sh_el1 *e = vm->el1;
	bool drained = false;
	unsigned int i, id;

	for (id = 0; id < SH_MAX_VCPUS; ++id) {
		struct sh_window *w = e->windows[id];

		if (!w || (!broadcast && id != cpu->id))
			continue;
		for (i = 0; i < SH_VIEWS; ++i) {
			struct sh_view *v = &w->views[i];
			u64 tag = v->tcr & BIT_ULL(22) ? v->ttbr1 : v->ttbr0;

			if (!v->valid || ((tag ^ operand) & GENMASK_ULL(55, 48)))
				continue;
			if (v == w->view) {
				if (id != cpu->id && !drained) {
					sh_el1_drain(e);
					drained = true;
				}
				w->entry_hint = 0;
				w->view = NULL;
			}
			sh_clear_view(w, v);
		}
	}
}

/* Caller owns the local CPU or has already drained remote entries. */
void sh_el1_reset(struct sh_el1 *e, unsigned int id)
{
	struct sh_window *w = e->windows[id];
	unsigned int i;

	if (!w)
		return;
	sh_flush_tlb(w->cpu);
	w->entry_hint = 0;
	w->view = NULL;
	w->view_clock = 0;
#ifdef SH_TIMING
	w->cpu->stats.el1_view_resets++;
#endif
	for (i = 0; i < SH_VIEWS; ++i)
		sh_clear_view(w, &w->views[i]);
}

void sh_el1_invalidate(struct sh_el1 *e, bool release)
{
	unsigned long idx;
	struct sh_frame *f;
	unsigned int i;

	if (!e)
		return;
	sh_el1_drain(e);
	for (i = 0; i < SH_MAX_VCPUS; i++)
		sh_el1_reset(e, i);
#ifdef SH_GHOST_LEAF
	/* Only after draining ALL windows and discarding every view and
	 * walk cache. ASID/VA invalidations never advance this epoch. */
	if (release)
		e->gpt_view_epoch = 0; /* all frames are about to be discarded */
	else if (e->gpt_view_epoch != ~0ULL)
		e->gpt_view_epoch++;
#endif
	if (!release)
		return;
	for (i = 0; i < SH_MEMSLOTS; ++i) {
		struct sh_watch *watch = &e->watch[i];

		if (watch->el1) {
			sh_mmu_interval_notifier_remove(&watch->interval);
			watch->el1 = NULL;
		}
	}
	/* Removal has synchronized with callbacks. No stale root can be
	 * reactivated. The physical page cache owns the pins. */
	WRITE_ONCE(e->stale, false);
#ifdef SH_GHOST_AUDIT
	/* Only real pin-set retirement changes the backing generation. A
	 * guest TLBI or a view-only reset does not release any pins. */
	if (e->pins && !++e->gpt_epoch) {
		e->sample_epoch = 0;
		e->gpt_epoch = 1;
	}
#endif
	xa_destroy(&e->frames);
#ifndef SH_GHOST_LEAF
	xa_destroy(&e->table_pages);
#endif
	xa_for_each(&e->backing, idx, f) {
		xa_erase(&e->backing, idx);
		sh_drop_clone(e, f);
#ifdef SH_QRD8450_510
		/* Single-page case of Android 12 mm/gup.c. Dirty the head,
		 * but release the original FOLL_PIN reference. */
		if (f->dirty) {
			struct page *head = compound_head(f->ram);

			if (!PageDirty(head))
				set_page_dirty_lock(head);
		}
		unpin_user_page(f->ram);
#else
		unpin_user_pages_dirty_lock(&f->ram, 1, f->dirty);
#endif
		kfree(f);
		cond_resched();
	}
	xa_destroy(&e->backing);
	e->pins = 0;
}

void sh_el1_remove(struct sh_el1 *e, unsigned int id)
{
	struct sh_window *w = e->windows[id];
	unsigned int i;

	if (!w)
		return;
	for (i = 0; i < SH_VIEWS; ++i) {
		struct sh_view *v = &w->views[i];

		if (v->root)
			sh_zap_level(v, v->root, SH_VA_BITS - 9, false);
		free_page((unsigned long)v->root);
		free_pages((unsigned long)v->empty, 1);
	}
	free_page((unsigned long)w->literals);
	kfree(w);
	e->windows[id] = NULL;
}

void sh_el1_free(struct sh_el1 *e)
{
	unsigned int i;

	if (!e)
		return;
	sh_el1_invalidate(e, true);
	for (i = 0; i < SH_MAX_VCPUS; i++)
		sh_el1_remove(e, i);
	kfree(e);
}

struct sh_el1 *sh_el1_alloc(struct mutex *lock)
{
	struct sh_el1 *e;

	if (PAGE_SIZE != 4096 || VA_BITS != 39 || !IS_ALIGNED((unsigned long)sh_el1_gate, PAGE_SIZE) ||
	    sh_el1_gate_end - sh_el1_gate != PAGE_SIZE)
		return ERR_PTR(-EOPNOTSUPP);
	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e)
		return ERR_PTR(-ENOMEM);
#ifdef SH_GHOST_AUDIT
	e->gpt_epoch = 1;
#endif
	xa_init(&e->frames);
	xa_init(&e->backing);
#ifndef SH_GHOST_LEAF
	xa_init(&e->table_pages);
#endif
	INIT_HLIST_HEAD(&e->executable);
	raw_spin_lock_init(&e->window_lock);
	init_waitqueue_head(&e->idle);
	e->lock = lock;
	return e;
}

int sh_el1_add(struct sh_el1 *e, struct sh_cpu *cpu)
{
	struct sh_window *w = kzalloc(sizeof(*w), GFP_KERNEL_ACCOUNT);
	unsigned int i;

	if (!w)
		return -ENOMEM;
	w->cpu = cpu;
	e->windows[cpu->id] = w;
	w->literals = (struct sh_literals *)__get_free_page(SH_ALLOC);
	if (!w->literals)
		goto fail;
	for (i = 0; i < SH_VIEWS; ++i) {
		struct sh_view *v = &w->views[i];
		u64 *gate;

		xa_init(&v->bindings);
#ifdef SH_TIMING
		v->owner = w;
#endif
		v->root = (u64 *)__get_free_page(SH_ALLOC);
		v->empty = (u64 *)__get_free_pages(SH_ALLOC, 1);
		if (!v->root || !v->empty)
			goto fail;
		v->upper = v->empty + PAGE_SIZE / sizeof(*v->empty);
		v->tables = 3;
		gate = sh_leaf(v, SH_GATE_VA);
		if (!gate)
			goto fail;
		*gate = page_to_phys(vmalloc_to_page(sh_el1_gate)) | SH_CODE;
		/* Private EL1 read-only literals sit in the same leaf table. */
		BUILD_BUG_ON((SH_GATE_VA & ((1 << 21) - 1)) != 0);
		gate[1] = virt_to_phys(w->literals) | SH_DATA | PTE_RDONLY;
	}
	return 0;
fail:
	sh_el1_remove(e, cpu->id);
	return -ENOMEM;
}

/* The VM mutex cannot be acquired from a notifier: the vCPU may be
 * faulting in a user page under that mutex. Instead revoke publication,
 * wait for the detached root and defer disposal to the vCPU. The only
 * wait here is for a hardware entry, never for a user memory access. */
static bool sh_revoke(struct mmu_interval_notifier *mn,
		      const struct mmu_notifier_range *range, unsigned long seq)
{
	struct sh_watch *w = container_of(mn, struct sh_watch, interval);
	struct sh_el1 *e = w->el1;
	unsigned long base = mn->interval_tree.start;
	unsigned long first = max(base, range->start), last = min(mn->interval_tree.last, range->end - 1);
	unsigned long index = w->gfn + ((first - base) >> PAGE_SHIFT);
#ifndef SH_GHOST_LEAF
	unsigned long table_index = index;
#endif
	unsigned long end = w->gfn + ((last - base) >> PAGE_SHIFT);
	unsigned long flags;
	bool busy = false, hit;

	raw_spin_lock_irqsave(&e->window_lock, flags);
	mmu_interval_set_seq(mn, seq);
	e->notifier_calls++;
	hit = xa_find(&e->frames, &index, end, XA_PRESENT) != NULL;
#ifndef SH_GHOST_LEAF
	/* The baseline can walk an unpinned descriptor page. */
	hit = hit || xa_find(&e->table_pages, &table_index, end, XA_PRESENT);
#endif
	if (hit) {
		/* Hits may coalesce. Classify the first cause only, even if
		 * a pin collision already requested a reset in this epoch. */
		e->notifier_hits++;
		if (!e->stale) {
			e->notifier_stale++;
			e->notifier_clear += range->event == MMU_NOTIFY_CLEAR;
			e->notifier_unmap += range->event == MMU_NOTIFY_UNMAP;
			e->notifier_protect += range->event == MMU_NOTIFY_PROTECTION_VMA ||
					       range->event == MMU_NOTIFY_PROTECTION_PAGE;
		}
		WRITE_ONCE(e->stale, true);
		busy = e->active;
	}
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	if (!busy)
		return true;
	if (!mmu_notifier_range_blockable(range))
		return false;
	sh_el1_drain(e);
	return true;
}

static const struct mmu_interval_notifier_ops sh_watch_ops = {
	.invalidate = sh_revoke,
};

static int sh_watch_slot(const struct sh_vm *vm, unsigned int slot)
{
	const struct kvm_userspace_memory_region *mem = &vm->slots[slot];
	struct sh_watch *w = &vm->el1->watch[slot];
	int ret;

	if (w->el1)
		return 0;
	w->el1 = vm->el1;
	w->gfn = mem->guest_phys_addr >> PAGE_SHIFT;
	ret = sh_mmu_interval_notifier_insert(&w->interval, current->mm, mem->userspace_addr,
					      mem->memory_size, &sh_watch_ops);
	if (ret)
		w->el1 = NULL;
	return ret;
}

#ifdef SH_GHOST_LEAF
static struct sh_frame *sh_pin(const struct sh_vm *vm, unsigned int slot, u64 ipa);

/* Bind by pinned backing, not by GFN or userspace VA. A descriptor-only
 * alias can name a page that a peer already has mapped writable. */
static void sh_table_seen(struct sh_el1 *e, struct sh_frame *f, u64 parent)
{
	f->table_epoch = e->gpt_view_epoch;
	if (f->table_seen) {
		/* Multiple observed parents or use at another level disqualify
		 * this backing for the rest of the pin lifetime. */
		if (f->l3_parent != parent)
			f->l3_parent = ~0ULL;
		if (!f->dormant)
			return;
		f->dormant = false;
		e->gpt_rearmed++;
	} else {
		f->table_seen = true;
		f->l3_parent = parent;
		e->gpt_tables++;
		if (f->gpt_gfn == ~0ULL)
			e->gpt_table_aliases++;
	}
	if (!f->clone && !hlist_empty(&f->aliases)) {
		sh_revoke_aliases(e, f);
		e->gpt_reprotected++;
	}
}

/* Lazy demotion is safe only for the current logical-RAM representation:
 * no derived translations survive a global reset, and a new walk revokes
 * every writable alias before consuming a descriptor. The zero parent is
 * an extra conservative filter, NOT a proof of guest ownership or a grant
 * to free, convert or transfer this page. Never inspect a guest pointer. */
static bool sh_table_active(struct sh_el1 *e, struct sh_frame *f)
{
	u64 addr = f->l3_parent;
	struct sh_frame *parent;
	unsigned long flags;
	bool detached;

	if (!f->table_seen || f->dormant)
		return false;
	if (f->table_epoch == e->gpt_view_epoch || addr == ~0ULL || f->gpt_gfn == ~0ULL)
		return true;
	parent = xa_load(&e->frames, addr >> PAGE_SHIFT);
	if (!parent || parent == f || parent->gpt_gfn != addr >> PAGE_SHIFT ||
	    parent->gpt_epoch != e->gpt_epoch || !parent->table_seen)
		return true;
	raw_spin_lock_irqsave(&e->window_lock, flags);
	detached = !e->stale && !READ_ONCE(((u64 *)page_address(parent->ram))[offset_in_page(addr) / 8]);
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	if (!detached)
		return true;
	f->dormant = true;
	e->gpt_dormant++;
	return false;
}
#endif

int sh_shadow_read_desc(const struct sh_vm *vm, unsigned int slot, u64 ipa, u64 *desc,
			u64 l3_parent)
{
#ifdef SH_GHOST_LEAF
	struct sh_el1 *e = vm->el1;
	struct sh_frame *f;
	unsigned long flags;

	/* sh_walk_tables has authorized this 8-byte access. Never follow a
	 * guest address as a host pointer. Use the same lifetime, reverse
	 * index and notifier sequence check as native RAM. No second copy. */
	if (unlikely(!IS_ALIGNED(ipa, sizeof(*desc))))
		return -EINVAL;
	f = sh_pin(vm, slot, ipa);
	if (IS_ERR(f))
		return PTR_ERR(f);
	sh_table_seen(e, f, l3_parent);
	raw_spin_lock_irqsave(&e->window_lock, flags);
	if (unlikely(e->stale)) {
		raw_spin_unlock_irqrestore(&e->window_lock, flags);
		return SH_TRAP;
	}
	*desc = READ_ONCE(((u64 *)page_address(f->ram))[offset_in_page(ipa) / sizeof(*desc)]);
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	e->gpt_desc_reads++;
	return 0;
#else
	const struct kvm_userspace_memory_region *mem = &vm->slots[slot];
	struct sh_el1 *e = vm->el1;
	struct sh_watch *w = &e->watch[slot];
	unsigned long hva = mem->userspace_addr + (ipa - mem->guest_phys_addr);
	unsigned long flags, seq;
	int ret = sh_watch_slot(vm, slot);

	if (ret)
		return ret;
	/* Register before sampling the descriptor. If the HVA changes
	 * during the copy, retry rather than consuming the incomplete walk. */
	if (!xa_load(&e->table_pages, ipa >> PAGE_SHIFT)) {
		ret = xa_err(xa_store(&e->table_pages, ipa >> PAGE_SHIFT, xa_mk_value(1), GFP_KERNEL_ACCOUNT));
		if (ret)
			return ret;
	}
	seq = sh_mmu_interval_read_begin(&w->interval);
	ret = copy_from_user(desc, (void __user *)hva, sizeof(*desc)) ? -EFAULT : 0;
	raw_spin_lock_irqsave(&e->window_lock, flags);
	if (mmu_interval_read_retry(&w->interval, seq) || e->stale)
		ret = SH_TRAP;
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	return ret;
#endif
}

static struct sh_frame *sh_pin(const struct sh_vm *vm, unsigned int slot, u64 ipa)
{
	const struct kvm_userspace_memory_region *mem = &vm->slots[slot];
	struct sh_el1 *e = vm->el1;
	struct sh_watch *w = &e->watch[slot];
	unsigned long index = ipa >> PAGE_SHIFT;
	unsigned long hva = mem->userspace_addr + ((ipa & PAGE_MASK) - mem->guest_phys_addr);
	struct sh_frame *f = xa_load(&e->frames, index);
	unsigned int flags = (mem->flags & KVM_MEM_READONLY) ? 0 : FOLL_WRITE;
	unsigned long irqflags, seq, pfn;
	struct page *page;
	bool fresh, retried = false;
	int ret;

	if (f)
		return f;
	ret = sh_watch_slot(vm, slot);
	if (ret)
		return ERR_PTR(ret);
retry_pin:
	seq = sh_mmu_interval_read_begin(&w->interval);
	ret = pin_user_pages_fast(hva, 1, flags | FOLL_LONGTERM, &page);
	if (ret != 1)
		return ERR_PTR(ret < 0 ? ret : -EFAULT);
	/* A long-term pin can move its own backing page. If the sequence
	 * already changed before publication, discard just this pin and
	 * retry once. A notification covering an existing frame still sets
	 * stale in sh_revoke(). Keep the locked post-insert check below for
	 * late races, repeated collisions and false negatives here. */
	if (unlikely(!retried && mmu_interval_check_retry(&w->interval, seq) &&
		     !READ_ONCE(e->stale))) {
		unpin_user_page(page);
		e->pin_retries++;
		retried = true;
		goto retry_pin;
	}
	pfn = page_to_pfn(page);
	f = xa_load(&e->backing, pfn);
	fresh = !f;
	if (fresh) {
		f = kzalloc(sizeof(*f), GFP_KERNEL_ACCOUNT);
		if (!f) {
			ret = -ENOMEM;
			goto unpin;
		}
		f->ram = page;
		INIT_HLIST_HEAD(&f->aliases);
		ret = xa_insert(&e->backing, pfn, f, GFP_KERNEL_ACCOUNT);
		if (ret)
			goto free_frame;
	}
	/* This entry is visible to sh_revoke before checking for collisions.
	 * A racing invalidation either sees it or changes the sequence. */
	ret = xa_insert(&e->frames, index, f, GFP_KERNEL_ACCOUNT);
	if (ret) {
		if (!fresh)
			goto unpin;
		xa_erase(&e->backing, pfn);
		goto free_frame;
	}
#ifdef SH_GHOST_AUDIT
	/* Record ownership only after both xarray insertions succeeded. A
	 * second GFN is legal in KVM, but the PFN no longer has an inverse. */
	f->gpt_epoch = e->gpt_epoch;
#ifdef SH_GHOST_LEAF
	if (!fresh && f->table_seen && f->gpt_gfn != ~0ULL)
		e->gpt_table_aliases++;
#endif
	f->gpt_gfn = fresh ? index : ~0ULL;
#endif
	if (!fresh)
		unpin_user_page(page);
	else
		e->pins++;
	raw_spin_lock_irqsave(&e->window_lock, irqflags);
	if (mmu_interval_read_retry(&w->interval, seq)) {
		e->pin_stale += !e->stale;
		WRITE_ONCE(e->stale, true);
	}
	raw_spin_unlock_irqrestore(&e->window_lock, irqflags);
	return f;
free_frame:
	kfree(f);
unpin:
	unpin_user_page(page);
	return ERR_PTR(ret);
}

/* A second guest frame can name this backing page without ever having
 * been mapped by a hardware fault. Resolve that alias before a software
 * write, and retire code even if copy_to_user later only partly succeeds. */
int sh_shadow_prepare_write(const struct sh_vm *vm, struct sh_cpu *cpu, unsigned int slot, u64 ipa)
{
	struct sh_frame *f = sh_pin(vm, slot, ipa);

	if (IS_ERR(f))
		return PTR_ERR(f);
	if (unlikely(READ_ONCE(vm->el1->stale)))
		return SH_TRAP;
	if (f->clone) {
		sh_revoke_aliases(vm->el1, f);
		sh_drop_clone(vm->el1, f);
		cpu->stats.el1_code_writes++;
	}
	return 0;
}

/* A VMM can modify a pinned page in place without changing its VMA.
 * Retire the snapshot as a unit, including all VA and GPA aliases. Inactive
 * snapshots are already compared with RAM by sh_install_code on refetch. */
static void sh_check_code(const struct sh_vm *vm, struct sh_cpu *cpu, struct sh_frame *f)
{
	if (f->clone && !hlist_empty(&f->aliases) &&
	    memcmp(f->original, page_address(f->ram), PAGE_SIZE)) {
		sh_revoke_aliases(vm->el1, f);
		sh_drop_clone(vm->el1, f);
		cpu->stats.el1_ic_reloads++;
	}
}

int sh_shadow_ic(const struct sh_vm *vm, struct sh_cpu *cpu, u32 insn)
{
	struct sh_el1 *e = vm->el1;
	struct sh_frame *f;
	u64 va, ipa;
	int slot, ret;

	if (sh_ic_all(insn)) {
		struct hlist_node *next;
#ifdef SH_TIMING
		u64 start = ktime_get_ns();
#endif

		/* Inactive clones are compared on every install. Only live
		 * code needs checking now. Revoking the last alias removes
		 * the current node, so save its successor before comparing. */
		cpu->stats.el1_ic_all++;
		hlist_for_each_entry_safe(f, next, &e->executable, executable) {
			cpu->stats.el1_ic_checks++;
			sh_check_code(vm, cpu, f);
			cond_resched();
		}
#ifdef SH_TIMING
		cpu->stats.el1_ic_all_ns += ktime_get_ns() - start;
#endif
		return SH_ADVANCE;
	}
	va = sh_read_x(cpu, insn & 31);
	ret = sh_resolve(vm, cpu, SH_LOAD, va, &ipa);
	if (ret) {
		if (ret == SH_TRAP)
			cpu->sys.esr |= BIT(8); /* Data Abort, CM */
		return ret;
	}
	slot = sh_slot(vm, ipa & PAGE_MASK, PAGE_SIZE, false);
	if (slot < 0)
		return slot == -ENOENT ? SH_ADVANCE : slot;
	/* Even a never-fetched GPA can alias a page executing elsewhere. */
	f = sh_pin(vm, slot, ipa);
	if (IS_ERR(f))
		return PTR_ERR(f);
	if (unlikely(READ_ONCE(e->stale)))
		return SH_TRAP;
	sh_check_code(vm, cpu, f);
	/* Only a detached vCPU can install a new execution mapping. With no
	 * live code on this physical page, all remaining lines on this VA
	 * page are redundant until the next exit. Never cache a live clone. */
	if (vm->nr_vcpus == 1 && !e->windows[cpu->id]->view->lower && va < SH_VA_LIMIT &&
	    (!f->clone || hlist_empty(&f->aliases)))
		e->windows[cpu->id]->entry_hint = ((va >> PAGE_SHIFT) << (SH_IC_VALID + 1)) | BIT_ULL(SH_IC_VALID);
	return SH_ADVANCE;
}

/* Keep one copy of the radix table. Slow exits classify the same immutable
 * instruction with the same operand constraints as the page scanner. */
static int sh_install_code(const struct sh_vm *vm, struct sh_cpu *cpu, struct sh_frame *f,
			   u64 *pte)
{
	struct sh_window *w = vm->el1->windows[cpu->id];
	int ret;

#ifdef SH_TIMING
	u64 start = ktime_get_ns();
#endif
	if (f->clone && (f->lower != w->view->lower || f->native_zva != w->native_zva ||
			 memcmp(f->original, page_address(f->ram), PAGE_SIZE))) {
		sh_revoke_aliases(vm->el1, f);
		sh_drop_clone(vm->el1, f);
	}
	if (!f->clone) {
		/* No writable alias may outlive the snapshot of this frame. */
		sh_revoke_aliases(vm->el1, f);
		f->original = (u32 *)__get_free_page(GFP_KERNEL_ACCOUNT);
		f->clone = (u32 *)__get_free_page(GFP_KERNEL_ACCOUNT);
		if (!f->original || !f->clone) {
			sh_drop_clone(vm->el1, f);
			return -ENOMEM;
		}
		vm->el1->clones++;
		f->lower = w->view->lower;
		f->native_zva = w->native_zva;
		memcpy(f->original, page_address(f->ram), PAGE_SIZE);
		sh_hyp_scan_words(f->clone, f->original, PAGE_SIZE / sizeof(u32), f->lower, f->native_zva);
#ifdef SH_QRD8450_510
		__flush_icache_range((unsigned long)f->clone, (unsigned long)f->clone + PAGE_SIZE);
#else
		caches_clean_inval_pou((unsigned long)f->clone, (unsigned long)f->clone + PAGE_SIZE);
#endif
		cpu->stats.el1_code_pages++;
	} else {
#ifdef SH_TIMING
		cpu->stats.el1_compare_ns += ktime_get_ns() - start;
#endif
		cpu->stats.el1_cache_hits++;
	}
	ret = sh_bind(vm->el1, w->view, f, cpu->core.regs.pc, pte);
	if (ret)
		return ret;
	/* EL1t runs with PAN set. A read-only user-accessible UXN mapping
	 * permits EL1 fetch but faults on privileged data reads. EL0 gets
	 * the inverse: user fetch, no user data access. A data read must
	 * observe the original page even when firmware relocates itself. */
	*pte = virt_to_phys(f->clone) | SH_ATTR | PTE_RDONLY |
		(w->view->lower ? PTE_PXN : PTE_USER | PTE_UXN);
	if (cpu->sys.sctlr & 1) {
		if (!cpu->stats.el1_mmu_fetches)
			pr_info("el1kvm: first MMU fetch PC=%#llx\n", cpu->core.regs.pc);
		cpu->stats.el1_mmu_fetches++;
	}
	cpu->vector_pending = false;
	return SH_TRAP; /* retry the faulting fetch */
}

int sh_shadow_word(const struct sh_vm *vm, struct sh_cpu *cpu, u32 *insn)
{
	u64 va = cpu->core.regs.pc;
	/* Decode exactly the snapshot that trapped, even if a guest page
	 * table changed between the fetch and the exception. */
	struct sh_binding *b = xa_load(&vm->el1->windows[cpu->id]->view->bindings, va >> PAGE_SHIFT);
	struct sh_frame *f = b ? b->frame : NULL;

	/* A peer may revoke this instruction while we reacquire the mutex.
	 * The faulting instruction has not retired. Fetch its new mapping. */
	if (!f || !f->original)
		return vm->nr_vcpus > 1 ? SH_TRAP : -ENOEXEC;
	*insn = f->original[(va & ~PAGE_MASK) / 4];
	return 0;
}

/* Called only with an active reference. The guest load reads the pinned
 * RAM bytes, even if the VMM modified them after the executable snapshot
 * was made. Instruction decode always uses the immutable snapshot. */
bool sh_shadow_mixed(struct sh_window *w, u64 far)
{
	struct sh_cpu *cpu = w->cpu;
	u64 pc = cpu->core.regs.pc;
	struct sh_binding *b;
	u32 insn;

	if ((pc ^ far) & PAGE_MASK)
		return false;
	b = xa_load(&w->view->bindings, pc >> PAGE_SHIFT);
	if (!b || !b->readable || !b->frame->original)
		return false;
	insn = b->frame->original[offset_in_page(pc) / 4];
	return sh_pinned_load(cpu, insn, far, page_address(b->frame->ram));
}

#ifdef SH_GHOST_AUDIT
/* Only pinned GFNs are known. A unique inverse now cannot authorize a
 * later access. The VM mutex stabilizes both indices and frame lifetime. */
static bool sh_leaf_matches(struct sh_el1 *e, struct sh_frame *f, u64 gfn, u64 leaf,
			    bool write, bool lower)
{
	return f && f->gpt_epoch == e->gpt_epoch &&
	       f == xa_load(&e->frames, gfn) &&
	       f == xa_load(&e->backing, (leaf & SH_ADDR) >> PAGE_SHIFT) &&
	       (f->gpt_gfn == gfn || f->gpt_gfn == ~0ULL) &&
	       !!(leaf & PTE_RDONLY) != write && !!(leaf & PTE_USER) == lower &&
	       (leaf & (PTE_PXN | PTE_UXN)) == (PTE_PXN | PTE_UXN);
}

static void sh_note_leaf(struct sh_el1 *e, struct sh_frame *back, u64 gfn)
{
	if (back->gpt_gfn == ~0ULL) {
		e->gpt_alias++;
		return;
	}
	/* Sample the last unique data mapping across a real teardown. Do
	 * not retain a pointer or use this sample to install a mapping. */
	if (e->sample_epoch && e->sample_gfn == gfn && e->sample_epoch != back->gpt_epoch)
		e->gpt_stale++;
	e->sample_epoch = back->gpt_epoch;
	e->sample_gfn = gfn;
	e->gpt_verified++;
}

#ifdef SH_GHOST_LEAF
/* Normal RAM only. Project the validated logical page through its current
 * pin. Never install a guest descriptor or trust guest permission bits.
 * A non-invertible backing uses the forward mapping from the original walk.
 * Call with the view detached, VM mutex held, and binding already prepared. */
static int sh_publish_data(struct sh_el1 *e, struct sh_frame *f, u64 ipa, u64 *pte,
			   bool write, bool lower)
{
	u64 gfn = ipa >> PAGE_SHIFT, leaf;
	unsigned long flags;

	leaf = page_to_phys(f->ram) | SH_DATA | (lower ? PTE_USER : 0) |
	       (write ? 0 : PTE_RDONLY);
	if (unlikely(!sh_leaf_matches(e, f, gfn, leaf, write, lower)))
		goto mismatch;
	/* sh_bind may sleep. Serialize the final stale check and publication
	 * against sh_revoke. A later revocation still blocks window entry. */
	raw_spin_lock_irqsave(&e->window_lock, flags);
	if (unlikely(e->stale)) {
		raw_spin_unlock_irqrestore(&e->window_lock, flags);
		e->gpt_retries++;
		return SH_TRAP;
	}
	WRITE_ONCE(*pte, leaf);
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	if (f->gpt_gfn != ~0ULL)
		e->gpt_published++;
	sh_note_leaf(e, f, gfn);
	return 0;
mismatch:
	e->gpt_mismatch++;
	return -EIO;
}
#endif
#endif

#ifdef SH_GHOST_LEAF
static void sh_table_dirty(const struct sh_vm *vm, struct sh_cpu *cpu, struct sh_frame *f,
			   int slot, u64 ipa)
{
	sh_mark_dirty(vm, slot, ipa - vm->slots[slot].guest_phys_addr);
	f->dirty = true;
	sh_flush_tlb(cpu);
}

/* A fault loses the hardware reservation. Model a failed STXR followed
 * by ONE fresh iteration of a side-effect-free retry loop. Do not infer
 * success from an old LDXR value. A mismatched cmpxchg leaves status=1
 * and lets the guest branch back to its own LDXR. No generic STXR, SP,
 * flag-setting operation or cross-page code here. The W variants are
 * acquire compare/exchange and release subtract, never plain stores. */
static int sh_table_retry(const struct sh_vm *vm, struct sh_cpu *cpu, struct sh_frame *f,
			  int slot, u64 va, u64 ipa, u32 insn)
{
	struct sh_el1 *e = vm->el1;
	struct sh_view *v = e->windows[cpu->id]->view;
	u64 pc = cpu->core.regs.pc;
	unsigned int rs = (insn >> 16) & 31, rn = (insn >> 5) & 31, rt = insn & 31;
	unsigned int old, expected = 31, back;
	struct sh_binding *b;
	const u32 *p;
	unsigned long flags;
	void *word = (u8 *)page_address(f->ram) + offset_in_page(ipa);
	u64 want, value;
	bool narrow = !(insn & BIT(30)), success;
	unsigned int at = offset_in_page(pc) / sizeof(*p);

	unsigned int release = sh_table_release_size(insn, va);

	if (rn == 31 || sh_read_x(cpu, rn) != va)
		return 0;
	/* Use the precise release width, never a wider read-modify-write:
	 * a peer may be modifying adjacent bytes independently. */
	if (release) {
		value = sh_read_x(cpu, rt);
		raw_spin_lock_irqsave(&e->window_lock, flags);
		if (unlikely(e->stale)) {
			raw_spin_unlock_irqrestore(&e->window_lock, flags);
			return SH_TRAP;
		}
		switch (release) {
		case 1: smp_store_release((u8 *)word, (u8)value); break;
		case 2: smp_store_release((u16 *)word, (u16)value); break;
		case 4: smp_store_release((u32 *)word, (u32)value); break;
		case 8: smp_store_release((u64 *)word, value); break;
		}
		raw_spin_unlock_irqrestore(&e->window_lock, flags);
		sh_table_dirty(vm, cpu, f, slot, ipa);
		if (release == 8)
			e->gpt_stlr++;
		else
			e->gpt_stlr_small++;
		return SH_ADVANCE;
	}
	if ((va & (narrow ? 3 : 7)) || rs == 31 || rs == rn || rs == rt || (pc & 3) ||
	    ((insn & 0xbfe0fc00U) != 0x88007c00U && (insn & 0xffe0fc00U) != 0x8800fc00U))
		return 0;
	b = xa_load(&v->bindings, pc >> PAGE_SHIFT);
	if (!b || !b->frame->original)
		return SH_TRAP;
	back = sh_retry_span(b->frame->original, PAGE_SIZE / sizeof(*p), at, insn);
	if (!back)
		return 0;
	p = b->frame->original + at;
	if (back == 2) {
		/* LDXR Wt,[Xn]; SUB Wt,Wt,Wm; STLXR Ws,Wt,[Xn]; CBNZ Ws,.-12.
		 * On retry the status and result registers have been clobbered,
		 * so neither may supply the decrement or the address. */
		u32 rm = (p[-1] >> 16) & 31, before, after;

		if (rt == 31 || rt == rn || rm == rt || rm == rs ||
		    p[-2] != (0x885f7c00U | (rn << 5) | rt) ||
		    p[-1] != (0x4b000000U | (rm << 16) | (rt << 5) | rt))
			return 0;
		raw_spin_lock_irqsave(&e->window_lock, flags);
		if (unlikely(e->stale)) {
			raw_spin_unlock_irqrestore(&e->window_lock, flags);
			return SH_TRAP;
		}
		before = READ_ONCE(*(u32 *)word);
		after = before - (u32)sh_read_x(cpu, rm);
		success = cmpxchg_release((u32 *)word, before, after) == before;
		raw_spin_unlock_irqrestore(&e->window_lock, flags);
		sh_write_x(cpu, rs, !success);
		if (!success) {
			e->gpt_failed++;
			return SH_ADVANCE;
		}
		sh_write_x(cpu, rt, after);
		sh_table_dirty(vm, cpu, f, slot, ipa);
		e->gpt_sub32++;
		return SH_ADVANCE;
	}
	p -= back;
	old = p[0] & 31;
	if ((narrow && back != 3) ||
	    p[0] != ((narrow ? 0x885ffc00U : 0xc85f7c00U) | (rn << 5) | old) || old == 31 ||
	    old == rs || old == rn || old == rt)
		return 0;
	if (back == 3) {
		expected = (p[1] >> 16) & 31;
		if (expected == rs || expected == old ||
		    p[1] != ((narrow ? 0x4a000000U : 0xca000000U) | (expected << 16) | (old << 5) | rs) ||
		    p[2] != ((narrow ? 0x35000060U : 0xb5000060U) | rs))
			return 0;
	}
	value = sh_read_x(cpu, rt);
	raw_spin_lock_irqsave(&e->window_lock, flags);
	if (unlikely(e->stale)) {
		raw_spin_unlock_irqrestore(&e->window_lock, flags);
		return SH_TRAP;
	}
	if (narrow) {
		want = (u32)sh_read_x(cpu, expected);
		success = cmpxchg_acquire((u32 *)word, (u32)want, (u32)value) == want;
	} else {
		want = back == 1 ? READ_ONCE(*(u64 *)word) : sh_read_x(cpu, expected);
		success = cmpxchg_relaxed((u64 *)word, want, value) == want;
	}
	raw_spin_unlock_irqrestore(&e->window_lock, flags);
	sh_write_x(cpu, rs, !success);
	if (!success) {
		e->gpt_failed++;
		return SH_ADVANCE;
	}
	sh_write_x(cpu, old, want);
	sh_table_dirty(vm, cpu, f, slot, ipa);
	if (narrow)
		e->gpt_cas32++;
	else if (back == 1)
		e->gpt_swap++;
	else
		e->gpt_cas++;
	return SH_ADVANCE;
}
#endif

int sh_shadow_fault(const struct sh_vm *vm, struct sh_cpu *cpu,
		    enum sh_access access, u64 va)
{
	struct sh_el1 *e = vm->el1;
	struct sh_window *w = e->windows[cpu->id];
	struct sh_frame *f;
	u64 ipa, *pte;
#ifndef SH_GHOST_LEAF
	u64 flags = SH_DATA;
#endif
	bool write = access == SH_STORE, device = false;
	int slot, ret;

#ifdef SH_TIMING
	u64 start = ktime_get_ns();
#endif
	if (access == SH_FETCH)
		cpu->stats.el1_fetch_faults++;
	else
		cpu->stats.el1_data_faults++;
	ret = sh_resolve_device(vm, cpu, access, va, &ipa, access == SH_FETCH ? NULL : &device);
#ifdef SH_TIMING
	cpu->stats.el1_walk_ns += ktime_get_ns() - start;
	if (access == SH_FETCH) {
		cpu->stats.el1_fetch_upper += va >= SH_UPPER_BASE;
		cpu->stats.el1_fetch_el0 += w->view->lower;
	}
#endif
	if (ret)
		return ret;
	/* Hardware top-byte ignore stays off. Only a successful guest walk
	 * can authorize tagged data. Never install a tagged hardware alias. */
	if (!sh_guest_va(va)) {
		if (access != SH_FETCH && (cpu->sys.sctlr & 1) &&
		    sh_guest_va(sign_extend64(va, 55)))
			return SH_SHADOW_DECODE;
		return -ERANGE;
	}
	/* A Normal shadow PTE would let later Device loads bypass alignment
	 * checks. Do not create a physical Device alias of cached host RAM. */
	if (device)
		return SH_SHADOW_DECODE;
	slot = sh_slot(vm, ipa & PAGE_MASK, PAGE_SIZE, write);
	if (slot == -ENOENT && access != SH_FETCH)
		return SH_SHADOW_DECODE;
	if (slot == -ENOENT)
		return (cpu->sys.sctlr & 1) ? sh_memory_abort(cpu, SH_FETCH, va, va, 0x10) : -ENOEXEC;
	if (slot < 0)
		return slot;
	f = sh_pin(vm, slot, ipa);
	if (IS_ERR(f))
		return PTR_ERR(f);
	if (unlikely(READ_ONCE(e->stale)))
		return SH_TRAP;
	if (cpu->sys.sctlr & 1) {
		const struct sh_translation *entry = sh_walk_entry(cpu, access, va);

		sh_note_block(w->view, va, (entry->page_attr >> SH_WALK_LEVEL_SHIFT) & 3);
	}
	pte = sh_leaf(w->view, va);
	if (!pte)
		return -ENOMEM;
	if (access == SH_FETCH)
		return sh_install_code(vm, cpu, f, pte);
	if (!write && f->clone && (*pte & SH_ADDR) == virt_to_phys(f->clone)) {
		cpu->stats.el1_code_reads++;
		/* Replacing our own instruction mapping would endlessly bounce
		 * between the instruction and data aborts. Read the original
		 * bytes once for this case. Other pages can just switch to NX. */
		if (!((cpu->core.regs.pc ^ va) & PAGE_MASK)) {
			struct sh_binding *b = xa_load(&w->view->bindings, va >> PAGE_SHIFT);

			/* This load has passed the guest walk, RAM and frame checks.
			 * Its permission expires with the binding on TLBI, context
			 * reset, backing change or revocation of the execution page. */
			if (b && b->frame == f)
				b->readable = true;
			cpu->stats.el1_mixed_reads++;
			return SH_SHADOW_DECODE;
		}
	}
	if (write && f->clone) {
		/* The instruction can be on the very page it is changing. Fetch
		 * its original word before the store removes all aliases. */
		return SH_SHADOW_DECODE;
	}
#ifdef SH_GHOST_LEAF
	/* The guest page remains logical RAM. For supported integer stores
	 * and pairs, use the existing checked transfer path and
	 * do not grant write access to the whole table. Other instructions
	 * still require native semantics (notably exclusive sequences). Once
	 * a native write binding exists, subsequent stores may not fault. */
	if (write && sh_table_active(e, f)) {
		u32 insn;

		ret = sh_shadow_word(vm, cpu, &insn);
		if (ret)
			return ret;
		if ((insn & ~31U) == 0xd50b7420U) {
			e->gpt_zva++;
			return SH_SHADOW_DECODE;
		}
		ret = sh_table_retry(vm, cpu, f, slot, va, ipa, insn);
		if (ret)
			return ret;
		if (sh_table_store_supported(cpu, insn, va)) {
			e->gpt_str++;
			return SH_SHADOW_DECODE;
		}
	}
#endif
	if (!write) {
		sh_unbind(w->view, va >> PAGE_SHIFT);
	} else {
		ret = sh_bind(e, w->view, f, va, pte);
		if (ret)
			return ret;
	}
#ifdef SH_GHOST_LEAF
	ret = sh_publish_data(e, f, ipa, pte, write, w->view->lower);
	if (ret) {
		if (write)
			sh_unbind(w->view, va >> PAGE_SHIFT);
		return ret;
	}
	if (write && f->dormant)
		e->gpt_dormant_writes++;
	else if (write && f->table_seen)
		e->gpt_native++;
#else
	if (w->view->lower)
		flags |= PTE_USER;
	if (!write)
		flags |= PTE_RDONLY;
	*pte = page_to_phys(f->ram) | flags;
#ifdef SH_GHOST_AUDIT
	if (sh_leaf_matches(e, f, ipa >> PAGE_SHIFT, READ_ONCE(*pte), write, w->view->lower))
		sh_note_leaf(e, f, ipa >> PAGE_SHIFT);
	else
		e->gpt_mismatch++;
#endif
#endif
	/* The root remains detached under the VM mutex until dirty accounting
	 * is complete. Failed publication must not dirty a new page. */
	if (write) {
		sh_mark_dirty(vm, slot, ipa - vm->slots[slot].guest_phys_addr);
		f->dirty = true;
	}
	cpu->stats.el1_ram_maps++;
#ifdef SH_TIMING
	cpu->stats.el1_map_upper += va >= SH_UPPER_BASE;
	cpu->stats.el1_map_el0 += w->view->lower;
#endif
	return SH_TRAP;
}
