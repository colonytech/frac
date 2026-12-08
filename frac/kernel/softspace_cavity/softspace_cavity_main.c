// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * softspace_cavity_main.c — Native Linux Kernel Driver for Elastic Softspace Cavities
 *
 * Mounts Softspace Skilling 3D Hilbert cavity memory as:
 *   - `/dev/softspace0` (sparse on-demand XArray paging across `1.000 x 10^15` B Nu lattice,
 *     mmap of primary 16 MiB Khet cube, and zero-drift Ba reversible overlay uncompute)
 *   - `/proc/softspace_meminfo` (elastic potential ceiling alongside exact resident Khet bytes)
 *   - `/sys/class/softspace/softspace0/{elastic_potential_bytes,resident_bytes,allocated_cavities,stage3_active_particles}`
 *   - Platform MMIO binding for `"colony,softspace-cavity"` apertures on frac Linux kernels.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/rwsem.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/random.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/io.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/xarray.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/device.h>
#include <crypto/hash.h>

#include "softspace_cavity.h"
#include "../../include/frac_merkle_canonical.h"
#include "../../include/frac_crypto128.h"

#define SOFTSPACE_MERKLE_TOTAL_NODES 5463U

static const size_t softspace_merkle_tier_lens[9] = {
	4096U, 1024U, 256U, 64U, 16U, 4U, 1U, 1U, 1U
};

static const size_t softspace_merkle_tier_offs[9] = {
	0U, 4096U, 5120U, 5376U, 5440U, 5456U, 5460U, 5461U, 5462U
};

struct softspace_sparse_page {
	bool created_in_overlay;
	bool dirty;
	u8 base[SOFTSPACE_PAGE_BYTES];
	u8 active[SOFTSPACE_PAGE_BYTES];
	u8 xor_delta[SOFTSPACE_PAGE_BYTES];
};

struct softspace_dev {
	struct rw_semaphore rwlock;
	u8 *active_pages;
	u8 *base_pages;
	u8 *xor_overlay;
	unsigned long *resident_bitmap;
	unsigned long *dirty_bitmap;
	struct xarray sparse_pages; /* On-demand 4 KiB pages for [16 MiB .. 10^15 B) */
	u64 sparse_allocated_count;
	u64 sparse_dirty_count;
	u64 on_demand_materializations;
	u32 stage3_active_particles;
	u32 bios_stage_mask;
	bool overlay_active;
	u64 chain_height;
	u64 interior_steps;
	atomic64_t boundary_erased_bits;
	u8 (*merkle_nodes)[32];
	bool merkle_built;
	u8 merkle_root[32];
	u8 httpc02_sync_root[32];
	u8 sip_key16[16];
	u8 sip128_tag[16];
	void __iomem *mmio_base;
	struct crypto_shash *sha256_tfm;
	struct proc_dir_entry *proc_entry;
	struct class *sys_class;
	struct device *sys_dev;
};

static struct softspace_dev *g_ssdev;

static u64 softspace_allocated_cavities_locked(struct softspace_dev *ss)
{
	u64 prim = bitmap_weight(ss->resident_bitmap, SOFTSPACE_HILBERT_SITES);

	return prim + ss->sparse_allocated_count;
}

static int softspace_sha256(struct softspace_dev *ss, const void *data, size_t len, u8 out[32])
{
	SHASH_DESC_ON_STACK(desc, ss->sha256_tfm);
	desc->tfm = ss->sha256_tfm;
	return crypto_shash_digest(desc, data, len, out);
}

static void softspace_merkle_hash_leaf_locked(struct softspace_dev *ss, u16 ord, u8 out[32])
{
	u8 xyz[3];
	u8 raw_sha[32];
	u8 leaf_pre[FRAC_MERKLE_LEAF_PREIMAGE_CAP];
	size_t leaf_len = 0U;

	softspace_hilbert_ord_to_xyz(ord, xyz);
	softspace_sha256(ss, ss->active_pages + (size_t)ord * SOFTSPACE_PAGE_BYTES,
			 SOFTSPACE_PAGE_BYTES, raw_sha);
	if (frac_merkle_format_leaf_preimage(ord, xyz, (u8)(ord % 12U),
					     SOFTSPACE_PAGE_BYTES, raw_sha,
					     leaf_pre, &leaf_len) == 0) {
		softspace_sha256(ss, leaf_pre, leaf_len, out);
	}
}

static void softspace_merkle_hash_tier_locked(struct softspace_dev *ss, u32 tier_label,
					      const u8 *children_32, size_t cnt, u8 out[32])
{
	u8 tier_pre[FRAC_MERKLE_TIER_PREIMAGE_CAP];
	size_t tier_len = 0U;

	if (frac_merkle_format_tier_preimage(tier_label, children_32, cnt,
					     tier_pre, &tier_len) == 0) {
		softspace_sha256(ss, tier_pre, tier_len, out);
	}
}

static void softspace_recompute_merkle_locked(struct softspace_dev *ss)
{
	size_t i, t;

	if (!ss->merkle_nodes)
		return;

	for (i = 0U; i < SOFTSPACE_HILBERT_SITES; ++i)
		softspace_merkle_hash_leaf_locked(ss, (u16)i, ss->merkle_nodes[i]);

	for (t = 0U; t < FRAC_MERKLE_NUM_TIERS; ++t) {
		size_t cur_n = softspace_merkle_tier_lens[t];
		size_t nxt_n = softspace_merkle_tier_lens[t + 1U];
		size_t cur_off = softspace_merkle_tier_offs[t];
		size_t nxt_off = softspace_merkle_tier_offs[t + 1U];
		u32 label = frac_merkle_tier_label(t);
		size_t g;

		for (g = 0U; g < nxt_n; ++g) {
			size_t base = g * 4U;
			size_t cnt = min_t(size_t, 4U, cur_n - base);

			softspace_merkle_hash_tier_locked(ss, label,
							  (const u8 *)&ss->merkle_nodes[cur_off + base],
							  cnt, ss->merkle_nodes[nxt_off + g]);
		}
	}

	memcpy(ss->merkle_root, ss->merkle_nodes[softspace_merkle_tier_offs[8]], 32U);
	frac_siphash24_128(ss->sip_key16, ss->merkle_root, 32U, ss->sip128_tag);
	ss->merkle_built = true;
}

static void softspace_merkle_update_leaf_locked(struct softspace_dev *ss, u16 ord)
{
	size_t idx, t;

	if (!ss->merkle_nodes || !ss->merkle_built || ord >= SOFTSPACE_HILBERT_SITES) {
		softspace_recompute_merkle_locked(ss);
		return;
	}

	softspace_merkle_hash_leaf_locked(ss, ord, ss->merkle_nodes[ord]);
	idx = (size_t)ord;

	for (t = 0U; t < FRAC_MERKLE_NUM_TIERS; ++t) {
		size_t cur_n = softspace_merkle_tier_lens[t];
		size_t cur_off = softspace_merkle_tier_offs[t];
		size_t nxt_off = softspace_merkle_tier_offs[t + 1U];
		size_t g = idx / 4U;
		size_t base = g * 4U;
		size_t cnt = min_t(size_t, 4U, cur_n - base);

		softspace_merkle_hash_tier_locked(ss, frac_merkle_tier_label(t),
						  (const u8 *)&ss->merkle_nodes[cur_off + base],
						  cnt, ss->merkle_nodes[nxt_off + g]);
		idx = g;
	}

	memcpy(ss->merkle_root, ss->merkle_nodes[softspace_merkle_tier_offs[8]], 32U);
	frac_siphash24_128(ss->sip_key16, ss->merkle_root, 32U, ss->sip128_tag);
}

static loff_t softspace_llseek(struct file *filp, loff_t offset, int whence)
{
	return fixed_size_llseek(filp, offset, whence, (loff_t)SOFTSPACE_ELASTIC_POTENTIAL_BYTES);
}

static ssize_t softspace_read(struct file *filp, char __user *buf, size_t count, loff_t *ppos)
{
	size_t pos = 0;
	ssize_t ret = 0;

	if (*ppos < 0 || (u64)*ppos >= SOFTSPACE_ELASTIC_POTENTIAL_BYTES)
		return 0;
	if ((u64)count > SOFTSPACE_ELASTIC_POTENTIAL_BYTES - (u64)*ppos)
		count = (size_t)(SOFTSPACE_ELASTIC_POTENTIAL_BYTES - (u64)*ppos);

	down_read(&g_ssdev->rwlock);
	while (pos < count) {
		u64 cur = (u64)*ppos + pos;
		u64 pg = cur >> 12;
		size_t in_pg = (size_t)(cur & (SOFTSPACE_PAGE_BYTES - 1U));
		size_t chunk = min_t(size_t, count - pos, SOFTSPACE_PAGE_BYTES - in_pg);

		if (cur < SOFTSPACE_CAVITY_RAM_BYTES) {
			if (copy_to_user(buf + pos, g_ssdev->active_pages + (size_t)cur, chunk)) {
				ret = -EFAULT;
				goto out_unlock;
			}
		} else {
			struct softspace_sparse_page *sp = xa_load(&g_ssdev->sparse_pages, (unsigned long)pg);

			if (!sp) {
				if (clear_user(buf + pos, chunk)) {
					ret = -EFAULT;
					goto out_unlock;
				}
			} else if (copy_to_user(buf + pos, sp->active + in_pg, chunk)) {
				ret = -EFAULT;
				goto out_unlock;
			}
		}
		pos += chunk;
	}
	*ppos += count;
	atomic64_add((s64)count * 8LL, &g_ssdev->boundary_erased_bits);
	ret = (ssize_t)count;

out_unlock:
	up_read(&g_ssdev->rwlock);
	return ret;
}

static ssize_t softspace_write(struct file *filp, const char __user *buf, size_t count, loff_t *ppos)
{
	size_t pos = 0, b;
	ssize_t ret = 0;

	if (*ppos < 0 || (u64)*ppos >= SOFTSPACE_ELASTIC_POTENTIAL_BYTES)
		return -ENOSPC;
	if ((u64)count > SOFTSPACE_ELASTIC_POTENTIAL_BYTES - (u64)*ppos)
		count = (size_t)(SOFTSPACE_ELASTIC_POTENTIAL_BYTES - (u64)*ppos);
	if (count == 0)
		return 0;

	down_write(&g_ssdev->rwlock);
	while (pos < count) {
		u64 cur = (u64)*ppos + pos;
		u64 pg = cur >> 12;
		size_t in_pg = (size_t)(cur & (SOFTSPACE_PAGE_BYTES - 1U));
		size_t chunk = min_t(size_t, count - pos, SOFTSPACE_PAGE_BYTES - in_pg);

		if (cur < SOFTSPACE_CAVITY_RAM_BYTES) {
			size_t pg_off = (size_t)pg * SOFTSPACE_PAGE_BYTES;

			if (copy_from_user(g_ssdev->active_pages + (size_t)cur, buf + pos, chunk)) {
				ret = -EFAULT;
				goto out_unlock;
			}
			if (!test_and_set_bit((unsigned long)pg, g_ssdev->resident_bitmap))
				g_ssdev->on_demand_materializations++;
			if (g_ssdev->overlay_active) {
				set_bit((unsigned long)pg, g_ssdev->dirty_bitmap);
				for (b = 0; b < SOFTSPACE_PAGE_BYTES; ++b)
					g_ssdev->xor_overlay[pg_off + b] =
						g_ssdev->active_pages[pg_off + b] ^ g_ssdev->base_pages[pg_off + b];
			}
		} else {
			struct softspace_sparse_page *sp = xa_load(&g_ssdev->sparse_pages, (unsigned long)pg);

			if (!sp) {
				sp = kzalloc(sizeof(*sp), GFP_KERNEL);
				if (!sp) {
					ret = -ENOMEM;
					goto out_unlock;
				}
				sp->created_in_overlay = g_ssdev->overlay_active;
				if (xa_err(xa_store(&g_ssdev->sparse_pages, (unsigned long)pg, sp, GFP_KERNEL))) {
					kfree(sp);
					ret = -ENOMEM;
					goto out_unlock;
				}
				g_ssdev->sparse_allocated_count++;
				g_ssdev->on_demand_materializations++;
			}
			if (copy_from_user(sp->active + in_pg, buf + pos, chunk)) {
				ret = -EFAULT;
				goto out_unlock;
			}
			if (g_ssdev->overlay_active) {
				if (!sp->dirty) {
					sp->dirty = true;
					g_ssdev->sparse_dirty_count++;
				}
				for (b = 0; b < SOFTSPACE_PAGE_BYTES; ++b)
					sp->xor_delta[b] = sp->active[b] ^ sp->base[b];
			} else {
				memcpy(sp->base + in_pg, sp->active + in_pg, chunk);
			}
		}
		pos += chunk;
	}
	*ppos += count;
	atomic64_add((s64)count * 8LL, &g_ssdev->boundary_erased_bits);
	ret = (ssize_t)count;

out_unlock:
	up_write(&g_ssdev->rwlock);
	return ret;
}

static int softspace_mmap(struct file *filp, struct vm_area_struct *vma)
{
	unsigned long len = vma->vm_end - vma->vm_start;

	if (len > SOFTSPACE_CAVITY_RAM_BYTES)
		return -EINVAL;
	return remap_vmalloc_range(vma, g_ssdev->active_pages, vma->vm_pgoff);
}

static long softspace_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	long ret = 0;

	if (cmd == SOFTSPACE_IOC_HILBERT_MAP) {
		struct softspace_hilbert_coord hc;

		if (copy_from_user(&hc, (void __user *)arg, sizeof(hc)))
			return -EFAULT;
		hc.ordinal &= 0xFFFU;
		softspace_hilbert_ord_to_xyz(hc.ordinal, hc.xyz);
		hc.vessel_d12 = hc.ordinal % 12U;
		if (copy_to_user((void __user *)arg, &hc, sizeof(hc)))
			return -EFAULT;
		return 0;
	}

	if (cmd == SOFTSPACE_IOC_GET_INFO) {
		struct softspace_cavity_info info;
		u64 alloc_cav;
		u32 dirty_prim;

		down_read(&g_ssdev->rwlock);
		alloc_cav = softspace_allocated_cavities_locked(g_ssdev);
		dirty_prim = bitmap_weight(g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES);
		memset(&info, 0, sizeof(info));
		info.abi_version = 2U;
		info.hilbert_sites = SOFTSPACE_HILBERT_SITES;
		info.page_bytes = SOFTSPACE_PAGE_BYTES;
		info.dirty_overlay_pages = dirty_prim + (u32)g_ssdev->sparse_dirty_count;
		info.elastic_potential_bytes = SOFTSPACE_ELASTIC_POTENTIAL_BYTES;
		info.resident_bytes = alloc_cav * SOFTSPACE_PAGE_BYTES;
		info.allocated_cavities = alloc_cav;
		info.stage3_active_particles = g_ssdev->stage3_active_particles;
		info.bios_stage_mask = g_ssdev->bios_stage_mask;
		info.interior_bijective_steps = g_ssdev->interior_steps;
		info.boundary_erased_bits = (u64)atomic64_read(&g_ssdev->boundary_erased_bits);
		info.chain_height = g_ssdev->chain_height;
		if (g_ssdev->mmio_base) {
			info.interior_bijective_steps += readl(g_ssdev->mmio_base + 0x28);
			info.stage3_active_particles = readl(g_ssdev->mmio_base + 0x58);
			info.bios_stage_mask = readl(g_ssdev->mmio_base + 0x80);
		}
		memcpy(info.merkle_root, g_ssdev->merkle_root, 32U);
		memcpy(info.httpc02_sync_root, g_ssdev->httpc02_sync_root, 32U);
		up_read(&g_ssdev->rwlock);
		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}

	down_write(&g_ssdev->rwlock);
	switch (cmd) {
	case SOFTSPACE_IOC_SEAL_CHECKPOINT: {
		struct softspace_overlay_op op = { 0 };
		struct softspace_sparse_page *sp;
		unsigned long idx, pg;
		u32 changed_pages = 0U;

		if (g_ssdev->merkle_built) {
			for (pg = 0U; pg < SOFTSPACE_HILBERT_SITES; ++pg) {
				size_t off = pg * SOFTSPACE_PAGE_BYTES;

				if (memcmp(g_ssdev->base_pages + off,
					   g_ssdev->active_pages + off,
					   SOFTSPACE_PAGE_BYTES) != 0) {
					memcpy(g_ssdev->base_pages + off,
					       g_ssdev->active_pages + off,
					       SOFTSPACE_PAGE_BYTES);
					set_bit(pg, g_ssdev->dirty_bitmap);
					changed_pages++;
				}
			}
		} else {
			memcpy(g_ssdev->base_pages, g_ssdev->active_pages, SOFTSPACE_CAVITY_RAM_BYTES);
			changed_pages = SOFTSPACE_HILBERT_SITES;
		}
		memset(g_ssdev->xor_overlay, 0, SOFTSPACE_CAVITY_RAM_BYTES);
		xa_for_each(&g_ssdev->sparse_pages, idx, sp) {
			memcpy(sp->base, sp->active, SOFTSPACE_PAGE_BYTES);
			memset(sp->xor_delta, 0, SOFTSPACE_PAGE_BYTES);
			sp->created_in_overlay = false;
			sp->dirty = false;
		}
		g_ssdev->sparse_dirty_count = 0;
		g_ssdev->overlay_active = false;
		g_ssdev->chain_height++;
		if (!g_ssdev->merkle_built || changed_pages > (SOFTSPACE_HILBERT_SITES / 2U)) {
			softspace_recompute_merkle_locked(g_ssdev);
		} else {
			for_each_set_bit(pg, g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES)
				softspace_merkle_update_leaf_locked(g_ssdev, (u16)pg);
		}
		bitmap_zero(g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES);
		op.dirty_pages_affected = changed_pages;
		softspace_sha256(g_ssdev, g_ssdev->merkle_root, 32U, g_ssdev->httpc02_sync_root);
		memcpy(op.merkle_root, g_ssdev->merkle_root, 32U);
		if (copy_to_user((void __user *)arg, &op, sizeof(op)))
			ret = -EFAULT;
		break;
	}
	case SOFTSPACE_IOC_BEGIN_OVERLAY: {
		struct softspace_sparse_page *sp;
		unsigned long idx;

		bitmap_zero(g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES);
		memset(g_ssdev->xor_overlay, 0, SOFTSPACE_CAVITY_RAM_BYTES);
		xa_for_each(&g_ssdev->sparse_pages, idx, sp) {
			memset(sp->xor_delta, 0, SOFTSPACE_PAGE_BYTES);
			sp->dirty = false;
			sp->created_in_overlay = false;
		}
		g_ssdev->sparse_dirty_count = 0;
		g_ssdev->overlay_active = true;
		break;
	}
	case SOFTSPACE_IOC_UNCOMPUTE_RESTORE: {
		struct softspace_overlay_op op = { 0 };
		struct softspace_sparse_page *sp;
		unsigned long pg, idx;
		size_t b, i;

		for_each_set_bit(pg, g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES) {
			size_t off = pg * SOFTSPACE_PAGE_BYTES;

			for (b = 0; b < SOFTSPACE_PAGE_BYTES; ++b)
				g_ssdev->active_pages[off + b] ^= g_ssdev->xor_overlay[off + b];
			if (g_ssdev->merkle_built)
				softspace_merkle_update_leaf_locked(g_ssdev, (u16)pg);
			op.dirty_pages_affected++;
		}
		bitmap_zero(g_ssdev->dirty_bitmap, SOFTSPACE_HILBERT_SITES);

		xa_for_each(&g_ssdev->sparse_pages, idx, sp) {
			if (sp->created_in_overlay) {
				xa_erase(&g_ssdev->sparse_pages, idx);
				kfree(sp);
				g_ssdev->sparse_allocated_count--;
				op.dirty_pages_affected++;
			} else if (sp->dirty) {
				for (b = 0; b < SOFTSPACE_PAGE_BYTES; ++b)
					sp->active[b] ^= sp->xor_delta[b];
				memset(sp->xor_delta, 0, SOFTSPACE_PAGE_BYTES);
				sp->dirty = false;
				op.dirty_pages_affected++;
				for (b = 0; b < SOFTSPACE_PAGE_BYTES; ++b) {
					if (sp->active[b] != sp->base[b])
						op.residual_byte_delta++;
				}
			}
		}
		g_ssdev->sparse_dirty_count = 0;
		g_ssdev->overlay_active = false;
		for (i = 0; i < SOFTSPACE_CAVITY_RAM_BYTES; ++i) {
			if (g_ssdev->active_pages[i] != g_ssdev->base_pages[i])
				op.residual_byte_delta++;
		}
		if (!g_ssdev->merkle_built || op.residual_byte_delta != 0ULL)
			softspace_recompute_merkle_locked(g_ssdev);
		memcpy(op.merkle_root, g_ssdev->merkle_root, 32U);
		if (copy_to_user((void __user *)arg, &op, sizeof(op)))
			ret = -EFAULT;
		break;
	}
	default:
		ret = -ENOTTY;
		break;
	}
	up_write(&g_ssdev->rwlock);
	return ret;
}

static int softspace_proc_show(struct seq_file *m, void *v)
{
	u64 alloc_cav, res_bytes;

	down_read(&g_ssdev->rwlock);
	alloc_cav = softspace_allocated_cavities_locked(g_ssdev);
	res_bytes = alloc_cav * SOFTSPACE_PAGE_BYTES;
	seq_printf(m, "SoftspaceAddressableRef: %llu kB\n",
		   (unsigned long long)(SOFTSPACE_ELASTIC_POTENTIAL_BYTES >> 10));
	seq_printf(m, "SoftspaceResidentKhet:   %llu kB\n",
		   (unsigned long long)(res_bytes >> 10));
	seq_printf(m, "SoftspaceElasticBytes:   %llu B (1.000 x 10^15 B addressable)\n",
		   (unsigned long long)SOFTSPACE_ELASTIC_POTENTIAL_BYTES);
	seq_printf(m, "SoftspaceResidentBytes:  %llu B\n",
		   (unsigned long long)res_bytes);
	seq_printf(m, "SoftspaceAllocatedPages: %llu\n",
		   (unsigned long long)alloc_cav);
	seq_printf(m, "SoftspaceSparsePages:    %llu\n",
		   (unsigned long long)g_ssdev->sparse_allocated_count);
	seq_printf(m, "SoftspaceStage3Partcls:  %u\n",
		   g_ssdev->stage3_active_particles);
	seq_printf(m, "SoftspaceSip128Tag:      %*phN\n", 16, g_ssdev->sip128_tag);
	up_read(&g_ssdev->rwlock);
	return 0;
}

static ssize_t elastic_potential_bytes_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%llu\n", (unsigned long long)SOFTSPACE_ELASTIC_POTENTIAL_BYTES);
}
static DEVICE_ATTR_RO(elastic_potential_bytes);

static ssize_t resident_bytes_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	u64 res;

	down_read(&g_ssdev->rwlock);
	res = softspace_allocated_cavities_locked(g_ssdev) * SOFTSPACE_PAGE_BYTES;
	up_read(&g_ssdev->rwlock);
	return sysfs_emit(buf, "%llu\n", (unsigned long long)res);
}
static DEVICE_ATTR_RO(resident_bytes);

static ssize_t allocated_cavities_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	u64 cav;

	down_read(&g_ssdev->rwlock);
	cav = softspace_allocated_cavities_locked(g_ssdev);
	up_read(&g_ssdev->rwlock);
	return sysfs_emit(buf, "%llu\n", (unsigned long long)cav);
}
static DEVICE_ATTR_RO(allocated_cavities);

static ssize_t stage3_active_particles_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", g_ssdev->stage3_active_particles);
}
static DEVICE_ATTR_RO(stage3_active_particles);

static struct attribute *softspace_sysfs_attrs[] = {
	&dev_attr_elastic_potential_bytes.attr,
	&dev_attr_resident_bytes.attr,
	&dev_attr_allocated_cavities.attr,
	&dev_attr_stage3_active_particles.attr,
	NULL,
};
ATTRIBUTE_GROUPS(softspace_sysfs);

static const struct file_operations softspace_fops = {
	.owner          = THIS_MODULE,
	.read           = softspace_read,
	.write          = softspace_write,
	.unlocked_ioctl = softspace_ioctl,
	.compat_ioctl   = softspace_ioctl,
	.mmap           = softspace_mmap,
	.llseek         = softspace_llseek,
};

static struct miscdevice softspace_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "softspace0",
	.fops  = &softspace_fops,
	.mode  = 0660,
};

static int softspace_plat_probe(struct platform_device *pdev)
{
	struct resource *res = platform_get_resource(pdev, IORESOURCE_MEM, 0);

	if (res && g_ssdev && !g_ssdev->mmio_base)
		g_ssdev->mmio_base = devm_ioremap_resource(&pdev->dev, res);
	return 0;
}

static const struct of_device_id softspace_of_match[] = {
	{ .compatible = "colony,softspace-cavity" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, softspace_of_match);

static struct platform_driver softspace_plat_driver = {
	.probe  = softspace_plat_probe,
	.driver = {
		.name           = "softspace_cavity",
		.of_match_table = softspace_of_match,
	},
};

static int __init softspace_cavity_init(void)
{
	int err;

	if (!frac_siphash24_128_selftest()) {
		pr_err("softspace_cavity: FAIL-CLOSED SipHash-2-4-128 KAT mismatch\n");
		return -EIO;
	}

	g_ssdev = kzalloc(sizeof(*g_ssdev), GFP_KERNEL);
	if (!g_ssdev)
		return -ENOMEM;

	init_rwsem(&g_ssdev->rwlock);
	atomic64_set(&g_ssdev->boundary_erased_bits, 0LL);
	get_random_bytes(g_ssdev->sip_key16, sizeof(g_ssdev->sip_key16));
	xa_init(&g_ssdev->sparse_pages);
	g_ssdev->active_pages    = vmalloc_user(SOFTSPACE_CAVITY_RAM_BYTES);
	g_ssdev->base_pages      = vzalloc(SOFTSPACE_CAVITY_RAM_BYTES);
	g_ssdev->xor_overlay     = vzalloc(SOFTSPACE_CAVITY_RAM_BYTES);
	g_ssdev->merkle_nodes    = vzalloc(SOFTSPACE_MERKLE_TOTAL_NODES * 32U);
	g_ssdev->resident_bitmap = bitmap_zalloc(SOFTSPACE_HILBERT_SITES, GFP_KERNEL);
	g_ssdev->dirty_bitmap    = bitmap_zalloc(SOFTSPACE_HILBERT_SITES, GFP_KERNEL);
	g_ssdev->sha256_tfm      = crypto_alloc_shash("sha256", 0, 0);

	if (!g_ssdev->active_pages || !g_ssdev->base_pages || !g_ssdev->xor_overlay ||
	    !g_ssdev->merkle_nodes || !g_ssdev->resident_bitmap || !g_ssdev->dirty_bitmap ||
	    IS_ERR(g_ssdev->sha256_tfm)) {
		err = -ENOMEM;
		goto err_free;
	}

	g_ssdev->chain_height = 1ULL;
	g_ssdev->stage3_active_particles = 1024U * SOFTSPACE_PARTICLES_PER_PAGE;
	g_ssdev->bios_stage_mask = 0x7U;
	softspace_recompute_merkle_locked(g_ssdev);

	err = misc_register(&softspace_miscdev);
	if (err)
		goto err_free;

	err = platform_driver_register(&softspace_plat_driver);
	if (err) {
		misc_deregister(&softspace_miscdev);
		goto err_free;
	}

	g_ssdev->proc_entry = proc_create_single("softspace_meminfo", 0444, NULL, softspace_proc_show);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	g_ssdev->sys_class = class_create("softspace");
#else
	g_ssdev->sys_class = class_create(THIS_MODULE, "softspace");
#endif
	if (!IS_ERR(g_ssdev->sys_class)) {
		g_ssdev->sys_dev = device_create_with_groups(g_ssdev->sys_class, NULL, MKDEV(0, 0),
							     g_ssdev, softspace_sysfs_groups, "softspace0");
	}

	pr_info("softspace_cavity: /dev/softspace0 + /proc/softspace_meminfo online (Nu ref 10^15 B, rwsem + SipHash-128)\n");
	return 0;

err_free:
	if (g_ssdev->sha256_tfm && !IS_ERR(g_ssdev->sha256_tfm))
		crypto_free_shash(g_ssdev->sha256_tfm);
	bitmap_free(g_ssdev->dirty_bitmap);
	bitmap_free(g_ssdev->resident_bitmap);
	vfree(g_ssdev->merkle_nodes);
	vfree(g_ssdev->xor_overlay);
	vfree(g_ssdev->base_pages);
	vfree(g_ssdev->active_pages);
	kfree(g_ssdev);
	g_ssdev = NULL;
	return err;
}

static void __exit softspace_cavity_exit(void)
{
	struct softspace_sparse_page *sp;
	unsigned long idx;

	if (!g_ssdev)
		return;
	if (!IS_ERR_OR_NULL(g_ssdev->sys_dev) && !IS_ERR_OR_NULL(g_ssdev->sys_class))
		device_destroy(g_ssdev->sys_class, MKDEV(0, 0));
	if (!IS_ERR_OR_NULL(g_ssdev->sys_class))
		class_destroy(g_ssdev->sys_class);
	if (g_ssdev->proc_entry)
		proc_remove(g_ssdev->proc_entry);
	platform_driver_unregister(&softspace_plat_driver);
	misc_deregister(&softspace_miscdev);
	xa_for_each(&g_ssdev->sparse_pages, idx, sp) {
		xa_erase(&g_ssdev->sparse_pages, idx);
		kfree(sp);
	}
	xa_destroy(&g_ssdev->sparse_pages);
	crypto_free_shash(g_ssdev->sha256_tfm);
	bitmap_free(g_ssdev->dirty_bitmap);
	bitmap_free(g_ssdev->resident_bitmap);
	vfree(g_ssdev->merkle_nodes);
	vfree(g_ssdev->xor_overlay);
	vfree(g_ssdev->base_pages);
	vfree(g_ssdev->active_pages);
	kfree(g_ssdev);
	g_ssdev = NULL;
}

module_init(softspace_cavity_init);
module_exit(softspace_cavity_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("colony.technology <frac@colony.technology>");
MODULE_DESCRIPTION("frac Elastic Softspace Cavity Driver (Ho Krater e Monas / 10^15 B Nu Lattice)");
