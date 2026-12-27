import { TwoClickArmController } from '../../../shared/ui/twoClickArm.js';

export const TWO_CLICK_GUARD_MS = 250;
export const TWO_CLICK_TIMEOUT_MS = 1500;

export function createTwoClickManager() {
  const slots = new Map();
  let activeFullKey = '';

  const applyIdleVisual = (slot) => {
    slot.btn.classList.remove('armed');
    slot.btn.setAttribute('aria-label', slot.idleAria);
    slot.labelEl.textContent = slot.idleLabel;
    if (typeof slot.onDisarm === 'function') slot.onDisarm();
  };

  const armCtrl = new TwoClickArmController({
    ttlMs: TWO_CLICK_TIMEOUT_MS,
    guardMs: TWO_CLICK_GUARD_MS,
    onArm(fullKey, ctx) {
      activeFullKey = fullKey;
      const slot = slots.get(ctx?.payload?.slotId);
      if (!slot) return;
      slot.btn.classList.remove('armed');
      void slot.btn.offsetWidth;
      slot.btn.classList.add('armed');
      slot.btn.setAttribute('aria-label', slot.armedAria);
      slot.labelEl.textContent = slot.armedLabel;
    },
    onCancel(fullKey, ctx) {
      if (activeFullKey === fullKey) activeFullKey = '';
      const slot = slots.get(ctx?.payload?.slotId);
      if (slot) applyIdleVisual(slot);
    },
    onConfirm(fullKey, ctx) {
      if (activeFullKey === fullKey) activeFullKey = '';
      const slot = slots.get(ctx?.payload?.slotId);
      if (slot) applyIdleVisual(slot);
      ctx?.payload?.onConfirmed?.();
    },
  });

  function register({ id, btn, labelEl, idleLabel, armedLabel, idleAria, armedAria, onDisarm = null }) {
    btn.style?.setProperty?.('--two-click-ms', `${TWO_CLICK_TIMEOUT_MS}ms`);
    const slot = { id, btn, labelEl, idleLabel, armedLabel, idleAria, armedAria, onDisarm };
    slots.set(id, slot);
    return {
      get armed() {
        return Boolean(activeFullKey && activeFullKey.startsWith(`${id}:`) && armCtrl.isArmed(activeFullKey));
      },
      get armedKey() {
        return this.armed ? activeFullKey.slice(id.length + 1) : '';
      },
      disarm() {
        if (activeFullKey && activeFullKey.startsWith(`${id}:`)) {
          armCtrl.cancel(activeFullKey, 'disarm');
        }
      },
      handleClick(key = '', onConfirmed) {
        if (btn.disabled) return;
        const normKey = String(key || '');
        const fullKey = `${id}:${normKey}`;
        if (activeFullKey && activeFullKey !== fullKey) {
          armCtrl.cancel(activeFullKey, 'mutual-exclusion');
        }
        armCtrl.trigger(fullKey, {
          payload: { slotId: id, key: normKey, onConfirmed },
        });
      },
    };
  }

  function disarmAll() {
    if (activeFullKey) {
      armCtrl.cancel(activeFullKey, 'disarm-all');
    }
  }

  function destroy() {
    activeFullKey = '';
    armCtrl.destroy();
  }

  return { register, disarmAll, destroy };
}
