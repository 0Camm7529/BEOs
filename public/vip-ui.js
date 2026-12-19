(function () {
    'use strict';

    const VIP_PLANS = [
        { id: 'vip_1d', days: 1, cost: 100, label: 'VIP 1 ngày', badge: 'Dùng thử' },
        { id: 'vip_3d', days: 3, cost: 250, label: 'VIP 3 ngày', badge: 'Tiết kiệm' },
        { id: 'vip_7d', days: 7, cost: 500, label: 'VIP 7 ngày', badge: 'Phổ biến' },
        { id: 'vip_15d', days: 15, cost: 900, label: 'VIP 15 ngày', badge: 'Tốt nhất' }
    ];

    const state = {
        coins: 0,
        isAdmin: false,
        isVip: false,
        vipUntil: null,
        accountRole: null,
        getToken: null,
        onBalanceUpdate: null,
        selectedPlanId: null,
        isExchanging: false,
        isCancelling: false,
        confirmingCancel: false,
        view: 'info', // 'info' | 'exchange'
        statusMessage: null, // { type: 'success' | 'error', text: string }
        infoMessage: null, // { type: 'success' | 'error', text: string }
    };

    const dom = {
        initialized: false,
        modal: null,
        backdrop: null,
        infoSections: [],
        exchangePanel: null,
        statusBanner: null,
        infoFeedback: null,
        cancelConfirmBox: null,
        exchangeBalance: null,
        exchangeExpiry: null,
        planList: null,
        confirmBox: null,
        confirmText: null,
        confirmBtn: null,
        cancelBtn: null,
        feedback: null,
    };

    function formatCoins(value) {
        const safe = Number.isFinite(Number(value)) ? Math.max(0, Math.floor(Number(value))) : 0;
        return safe.toLocaleString('vi-VN');
    }

    function formatExpiry(isoStr) {
        if (!isoStr) return '';
        const ms = Date.parse(isoStr);
        if (!Number.isFinite(ms)) return '';
        const d = new Date(ms);
        const dd = String(d.getDate()).padStart(2, '0');
        const mm = String(d.getMonth() + 1).padStart(2, '0');
        const yyyy = d.getFullYear();
        const hh = String(d.getHours()).padStart(2, '0');
        const min = String(d.getMinutes()).padStart(2, '0');
        return `${dd}/${mm}/${yyyy} ${hh}:${min}`;
    }

    function computeRole() {
        if (state.accountRole === 'TEACHER' || state.accountRole === 'VIP' || state.accountRole === 'STUDENT') {
            return state.accountRole;
        }
        if (state.isAdmin) return 'TEACHER';
        if (state.isVip) return 'VIP';
        return 'STUDENT';
    }

    function injectStyles() {
        if (document.getElementById('beos-vip-ui-style')) return;
        const style = document.createElement('style');
        style.id = 'beos-vip-ui-style';
        style.textContent = `
            .user-role {
                display: inline-flex;
                flex-wrap: wrap;
                align-items: center;
                gap: 5px;
                max-width: 100%;
                margin: 2px 0 3px;
            }
            .user-role[hidden] { display: none !important; }
            .user-role-chip {
                display: inline-flex;
                align-items: center;
                gap: 4px;
                width: fit-content;
                padding: 2px 7px;
                border-radius: 6px;
                font-size: 0.64rem;
                font-weight: 800;
                letter-spacing: 0.55px;
                text-transform: uppercase;
                line-height: 1.35;
                white-space: nowrap;
            }
            .user-role-chip i { font-size: 0.6rem; }
            .user-role-chip.role-student {
                background-color: rgba(59, 130, 246, 0.14);
                border: 1px solid rgba(96, 165, 250, 0.28);
                color: #93c5fd;
            }
            .user-role-chip.role-vip {
                background-color: rgba(245, 158, 11, 0.18);
                border: 1px solid rgba(251, 191, 36, 0.44);
                color: #fde68a;
            }
            .user-role-chip.role-teacher {
                background-color: rgba(16, 185, 129, 0.16);
                border: 1px solid rgba(52, 211, 153, 0.4);
                color: #6ee7b7;
            }

            .vip-active-banner {
                display: flex;
                align-items: center;
                justify-content: space-between;
                flex-wrap: wrap;
                gap: 8px 10px;
                padding: 10px 12px;
                border-radius: 12px;
                background-color: rgba(245, 158, 11, 0.12);
                border: 1px solid rgba(251, 191, 36, 0.32);
                color: #fde68a;
                font-size: 0.78rem;
                font-weight: 700;
                line-height: 1.35;
            }
            .vip-active-banner[hidden] { display: none !important; }
            .vip-active-banner-info {
                display: inline-flex;
                align-items: center;
                gap: 8px;
                min-width: 0;
                flex: 1;
            }
            .vip-active-banner-info i { color: #fbbf24; flex-shrink: 0; }

            .vip-cancel-btn {
                padding: 5px 10px;
                border-radius: 8px;
                border: 1px solid rgba(248, 113, 113, 0.42);
                background-color: rgba(239, 68, 68, 0.14);
                color: #fecaca;
                font-family: inherit;
                font-size: 0.72rem;
                font-weight: 800;
                cursor: pointer;
                white-space: nowrap;
                transition: background-color 0.15s ease, border-color 0.15s ease;
                flex-shrink: 0;
            }
            .vip-cancel-btn:hover:not(:disabled) {
                background-color: rgba(239, 68, 68, 0.28);
                border-color: rgba(248, 113, 113, 0.65);
            }
            .vip-cancel-btn:disabled {
                opacity: 0.6;
                cursor: wait;
            }

            .vip-cancel-confirm {
                display: flex;
                flex-direction: column;
                gap: 9px;
                padding: 12px 13px;
                border-radius: 12px;
                background-color: rgba(239, 68, 68, 0.12);
                border: 1px solid rgba(248, 113, 113, 0.4);
            }
            .vip-cancel-confirm[hidden] { display: none !important; }
            .vip-cancel-warning {
                display: flex;
                align-items: flex-start;
                gap: 8px;
                font-size: 0.78rem;
                font-weight: 700;
                color: #fecaca;
                line-height: 1.42;
            }
            .vip-cancel-warning i {
                color: #f87171;
                margin-top: 2px;
                flex-shrink: 0;
            }
            .vip-cancel-confirm-actions {
                display: flex;
                gap: 8px;
            }
            .vip-cancel-confirm-actions button {
                flex: 1;
                padding: 8px 11px;
                border-radius: 9px;
                font-family: inherit;
                font-size: 0.78rem;
                font-weight: 800;
                cursor: pointer;
                transition: filter 0.15s ease, background-color 0.15s ease;
            }
            .vip-cancel-keep {
                border: 1px solid rgba(148, 163, 184, 0.28);
                background-color: #060c18;
                color: #e2e8f0;
            }
            .vip-cancel-danger {
                border: 1px solid rgba(248, 113, 113, 0.55);
                background-color: #dc2626;
                color: #ffffff;
            }
            .vip-cancel-danger:hover:not(:disabled) {
                filter: brightness(1.08);
            }
            .vip-cancel-confirm-actions button:disabled {
                opacity: 0.65;
                cursor: wait;
            }

            /* Collapsible Utility & Rewards drawer box */
            .drawer-box.utility-box {
                gap: 0;
            }
            .utility-box-toggle {
                width: 100%;
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 8px;
                padding: 4px 6px;
                border: none;
                border-radius: 8px;
                background: transparent;
                color: var(--text-dim, #64748b);
                font-family: inherit;
                font-size: 0.68rem;
                font-weight: 800;
                text-transform: uppercase;
                letter-spacing: 0.5px;
                cursor: pointer;
                transition: color 0.16s ease, background-color 0.16s ease;
            }
            .utility-box-toggle:hover {
                color: #e2e8f0;
                background-color: rgba(59, 130, 246, 0.08);
            }
            .utility-chevron {
                font-size: 0.68rem;
                transition: transform 0.2s ease;
            }
            .drawer-box.utility-box.open .utility-chevron {
                transform: rotate(180deg);
                color: var(--accent-soft, #93c5fd);
            }
            .utility-box-content {
                display: none;
                flex-direction: column;
                gap: 6px;
                margin-top: 6px;
            }
            .drawer-box.utility-box.open .utility-box-content {
                display: flex;
            }

            /* Direct Admin Panel drawer link */
            a.drawer-box.admin-box.admin-direct-link {
                display: flex;
                flex-direction: row;
                align-items: center;
                justify-content: space-between;
                gap: 8px;
                padding: 11px 12px;
                text-decoration: none;
                color: #dbeafe;
                font-size: 0.84rem;
                font-weight: 800;
                transition: background-color 0.16s ease, border-color 0.16s ease, transform 0.12s ease;
            }
            a.drawer-box.admin-box.admin-direct-link.hidden {
                display: none !important;
            }
            a.drawer-box.admin-box.admin-direct-link:hover {
                background-color: rgba(37, 99, 235, 0.22);
                border-color: rgba(96, 165, 250, 0.5);
                color: #ffffff;
            }
            a.drawer-box.admin-box.admin-direct-link .admin-direct-left {
                display: inline-flex;
                align-items: center;
                gap: 9px;
            }
            a.drawer-box.admin-box.admin-direct-link .admin-direct-left i {
                width: 18px;
                text-align: center;
                color: #60a5fa;
                font-size: 0.92rem;
            }
            a.drawer-box.admin-box.admin-direct-link .chevron {
                color: #93c5fd;
                font-size: 0.72rem;
            }

            .vip-exchange-panel {
                display: flex;
                flex-direction: column;
                gap: 12px;
            }
            .vip-exchange-panel[hidden] { display: none !important; }

            .vip-exchange-bar {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 10px;
                flex-wrap: wrap;
            }
            .vip-back-btn {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 6px 11px;
                border-radius: 9px;
                border: 1px solid rgba(59, 130, 246, 0.22);
                background-color: #060c18;
                color: #cbd5e1;
                font-family: inherit;
                font-size: 0.78rem;
                font-weight: 700;
                cursor: pointer;
                transition: border-color 0.15s ease, color 0.15s ease;
            }
            .vip-back-btn:hover {
                border-color: rgba(96, 165, 250, 0.48);
                color: #ffffff;
            }
            .vip-balance-chip {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 6px 11px;
                border-radius: 9px;
                background-color: rgba(245, 158, 11, 0.12);
                border: 1px solid rgba(251, 191, 36, 0.3);
                color: #fde68a;
                font-size: 0.8rem;
                font-weight: 800;
            }
            .vip-balance-chip i { color: #fbbf24; }

            .vip-exchange-note {
                font-size: 0.76rem;
                color: #94a3b8;
                line-height: 1.4;
            }

            .vip-plan-list {
                display: flex;
                flex-direction: column;
                gap: 9px;
            }
            .vip-plan-card {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
                padding: 12px 13px;
                border-radius: 13px;
                background-color: #060c18;
                border: 1px solid rgba(59, 130, 246, 0.18);
                transition: border-color 0.15s ease, background-color 0.15s ease;
            }
            .vip-plan-card.selected {
                border-color: rgba(251, 191, 36, 0.6);
                background-color: rgba(245, 158, 11, 0.08);
            }
            .vip-plan-info {
                display: flex;
                flex-direction: column;
                gap: 3px;
                min-width: 0;
            }
            .vip-plan-title-row {
                display: flex;
                align-items: center;
                gap: 7px;
                flex-wrap: wrap;
            }
            .vip-plan-name {
                font-size: 0.92rem;
                font-weight: 800;
                color: #f8fafc;
            }
            .vip-plan-cost {
                display: inline-flex;
                align-items: center;
                gap: 5px;
                font-size: 0.78rem;
                font-weight: 700;
                color: #fde68a;
            }
            .vip-plan-cost i { color: #fbbf24; font-size: 0.72rem; }
            .vip-plan-btn {
                padding: 8px 14px;
                border-radius: 10px;
                border: 1px solid rgba(251, 191, 36, 0.45);
                background: linear-gradient(135deg, #f59e0b, #d97706);
                color: #05080f;
                font-family: inherit;
                font-size: 0.8rem;
                font-weight: 800;
                cursor: pointer;
                white-space: nowrap;
                transition: filter 0.15s ease, opacity 0.15s ease;
                flex-shrink: 0;
            }
            .vip-plan-btn:hover:not(:disabled) { filter: brightness(1.08); }
            .vip-plan-btn:disabled {
                background: rgba(148, 163, 184, 0.14);
                border-color: rgba(148, 163, 184, 0.24);
                color: #94a3b8;
                cursor: not-allowed;
            }

            .vip-confirm-box {
                display: flex;
                flex-direction: column;
                gap: 9px;
                padding: 12px 13px;
                border-radius: 13px;
                background-color: rgba(245, 158, 11, 0.1);
                border: 1px solid rgba(251, 191, 36, 0.38);
            }
            .vip-confirm-box[hidden] { display: none !important; }
            .vip-confirm-text {
                font-size: 0.82rem;
                font-weight: 700;
                color: #fef3c7;
                line-height: 1.4;
            }
            .vip-confirm-actions {
                display: flex;
                gap: 8px;
            }
            .vip-confirm-actions button {
                flex: 1;
                padding: 9px 12px;
                border-radius: 10px;
                font-family: inherit;
                font-size: 0.8rem;
                font-weight: 800;
                cursor: pointer;
                transition: filter 0.15s ease, opacity 0.15s ease;
            }
            .vip-confirm-cancel {
                border: 1px solid rgba(148, 163, 184, 0.28);
                background-color: #060c18;
                color: #e2e8f0;
            }
            .vip-confirm-submit {
                border: 1px solid rgba(251, 191, 36, 0.45);
                background: linear-gradient(135deg, #f59e0b, #d97706);
                color: #05080f;
            }
            .vip-confirm-actions button:disabled {
                opacity: 0.65;
                cursor: wait;
            }

            .vip-exchange-feedback {
                padding: 10px 12px;
                border-radius: 11px;
                font-size: 0.8rem;
                font-weight: 700;
                line-height: 1.4;
            }
            .vip-exchange-feedback[hidden] { display: none !important; }
            .vip-exchange-feedback.success {
                background-color: rgba(16, 185, 129, 0.14);
                border: 1px solid rgba(52, 211, 153, 0.4);
                color: #a7f3d0;
            }
            .vip-exchange-feedback.error {
                background-color: rgba(239, 68, 68, 0.14);
                border: 1px solid rgba(248, 113, 113, 0.4);
                color: #fecaca;
            }
        `;
        document.head.appendChild(style);
    }

    function createRoleChip(modifierClass, iconClass, text) {
        const chip = document.createElement('span');
        chip.className = `user-role-chip ${modifierClass}`;
        const icon = document.createElement('i');
        icon.className = iconClass;
        const label = document.createElement('span');
        label.textContent = text;
        chip.appendChild(icon);
        chip.appendChild(label);
        return chip;
    }

    function renderRoleBadge() {
        const roleEl = document.getElementById('drawer-role');
        if (!roleEl) return;

        if (!state.accountRole) {
            roleEl.hidden = true;
            roleEl.textContent = '';
            roleEl.className = 'user-role';
            return;
        }

        const isTeacher = state.isAdmin === true || state.accountRole === 'TEACHER';
        const hasVip = state.isVip === true || state.accountRole === 'VIP';

        roleEl.hidden = false;
        roleEl.className = 'user-role';
        roleEl.textContent = '';

        if (isTeacher) {
            roleEl.appendChild(createRoleChip('role-teacher', 'fa-solid fa-shield-halved', 'TEACHER'));
        } else {
            roleEl.appendChild(createRoleChip('role-student', 'fa-solid fa-user-graduate', 'STUDENT'));
        }

        if (hasVip) {
            roleEl.appendChild(createRoleChip('role-vip', 'fa-solid fa-crown', 'VIP'));
        }
    }

    function renderVipStatusBanner() {
        if (!dom.statusBanner) return;
        const expiryText = state.isVip ? formatExpiry(state.vipUntil) : '';
        if (state.isVip && expiryText) {
            dom.statusBanner.hidden = false;
            dom.statusBanner.textContent = '';

            const info = document.createElement('div');
            info.className = 'vip-active-banner-info';
            const icon = document.createElement('i');
            icon.className = 'fa-solid fa-crown';
            const span = document.createElement('span');
            span.textContent = `Đang có VIP • Hết hạn: ${expiryText}`;
            info.appendChild(icon);
            info.appendChild(span);

            const cancelVipBtn = document.createElement('button');
            cancelVipBtn.type = 'button';
            cancelVipBtn.className = 'vip-cancel-btn';
            cancelVipBtn.disabled = state.isCancelling || state.isExchanging;
            cancelVipBtn.textContent = state.confirmingCancel ? 'Đang chọn...' : 'Xóa VIP';
            cancelVipBtn.addEventListener('click', () => {
                if (state.isCancelling || state.isExchanging) return;
                state.confirmingCancel = !state.confirmingCancel;
                state.infoMessage = null;
                state.statusMessage = null;
                renderExchangeView();
            });

            dom.statusBanner.appendChild(info);
            dom.statusBanner.appendChild(cancelVipBtn);
        } else {
            dom.statusBanner.hidden = true;
            dom.statusBanner.textContent = '';
            state.confirmingCancel = false;
        }

        if (dom.cancelConfirmBox) {
            dom.cancelConfirmBox.hidden = !(state.isVip && state.confirmingCancel);
            const keepBtn = dom.cancelConfirmBox.querySelector('.vip-cancel-keep');
            const dangerBtn = dom.cancelConfirmBox.querySelector('.vip-cancel-danger');
            if (keepBtn) keepBtn.disabled = state.isCancelling;
            if (dangerBtn) {
                dangerBtn.disabled = state.isCancelling;
                dangerBtn.textContent = state.isCancelling ? 'Đang xóa...' : 'Xác nhận xóa VIP';
            }
        }

        if (dom.infoFeedback) {
            if (state.view === 'info' && state.infoMessage && state.infoMessage.text) {
                dom.infoFeedback.hidden = false;
                dom.infoFeedback.className = `vip-exchange-feedback ${state.infoMessage.type}`;
                dom.infoFeedback.textContent = state.infoMessage.text;
            } else {
                dom.infoFeedback.hidden = true;
                dom.infoFeedback.textContent = '';
            }
        }
    }

    function renderExchangeView() {
        if (!dom.initialized) return;

        const showingExchange = state.view === 'exchange';
        dom.infoSections.forEach((el) => {
            el.style.display = showingExchange ? 'none' : '';
        });
        dom.exchangePanel.hidden = !showingExchange;

        renderVipStatusBanner();

        if (dom.exchangeBalance) {
            dom.exchangeBalance.textContent = `${formatCoins(state.coins)} coins`;
        }

        if (dom.exchangeExpiry) {
            if (state.isVip && state.vipUntil) {
                dom.exchangeExpiry.textContent = `VIP hiện tại đến ${formatExpiry(state.vipUntil)}. Đổi thêm sẽ được cộng dồn ngày.`;
            } else {
                dom.exchangeExpiry.textContent = 'Chọn gói VIP để quy đổi trực tiếp từ số dư coins của bạn.';
            }
        }

        // Render plan list safely via DOM APIs
        dom.planList.textContent = '';
        for (const plan of VIP_PLANS) {
            const affordable = state.coins >= plan.cost;
            const isSelected = state.selectedPlanId === plan.id;

            const card = document.createElement('div');
            card.className = `vip-plan-card${isSelected ? ' selected' : ''}`;

            const info = document.createElement('div');
            info.className = 'vip-plan-info';

            const name = document.createElement('div');
            name.className = 'vip-plan-name';
            name.textContent = plan.label;

            const cost = document.createElement('div');
            cost.className = 'vip-plan-cost';
            const coinIcon = document.createElement('i');
            coinIcon.className = 'fa-solid fa-coins';
            const costText = document.createElement('span');
            costText.textContent = `${formatCoins(plan.cost)} coins`;
            cost.appendChild(coinIcon);
            cost.appendChild(costText);

            info.appendChild(name);
            info.appendChild(cost);

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'vip-plan-btn';
            btn.disabled = state.isExchanging || state.isCancelling || !affordable;
            btn.textContent = affordable ? 'Đổi ngay' : 'Thiếu coins';
            btn.addEventListener('click', () => {
                if (state.isExchanging || state.isCancelling || state.coins < plan.cost) return;
                state.selectedPlanId = plan.id;
                state.confirmingCancel = false;
                state.statusMessage = null;
                state.infoMessage = null;
                renderExchangeView();
            });

            card.appendChild(info);
            card.appendChild(btn);
            dom.planList.appendChild(card);
        }

        // Render confirmation box
        const selectedPlan = VIP_PLANS.find((p) => p.id === state.selectedPlanId) || null;
        if (selectedPlan) {
            dom.confirmBox.hidden = false;
            dom.confirmText.textContent = `Xác nhận dùng ${formatCoins(selectedPlan.cost)} coins để đổi ${selectedPlan.label}?`;
            dom.confirmBtn.disabled = state.isExchanging;
            dom.cancelBtn.disabled = state.isExchanging;
            dom.confirmBtn.textContent = state.isExchanging ? 'Đang xử lý...' : 'Xác nhận đổi';
        } else {
            dom.confirmBox.hidden = true;
        }

        // Render feedback message
        if (state.statusMessage && state.statusMessage.text) {
            dom.feedback.hidden = false;
            dom.feedback.className = `vip-exchange-feedback ${state.statusMessage.type}`;
            dom.feedback.textContent = state.statusMessage.text;
        } else {
            dom.feedback.hidden = true;
            dom.feedback.textContent = '';
        }
    }

    async function handleConfirmExchange() {
        if (state.isExchanging) return;
        const plan = VIP_PLANS.find((p) => p.id === state.selectedPlanId);
        if (!plan) return;

        if (typeof state.getToken !== 'function') {
            state.statusMessage = { type: 'error', text: 'Vui lòng đăng nhập để đổi VIP.' };
            renderExchangeView();
            return;
        }

        state.isExchanging = true;
        state.statusMessage = null;
        renderExchangeView();

        try {
            const token = await state.getToken();
            if (!token) {
                state.statusMessage = { type: 'error', text: 'Vui lòng đăng nhập để đổi VIP.' };
                return;
            }

            const res = await fetch('/api/giftcode/exchange-vip', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify({ planId: plan.id })
            });
            const data = await res.json().catch(() => ({}));

            if (!res.ok || !data.ok) {
                state.statusMessage = {
                    type: 'error',
                    text: data.error || 'Không thể đổi VIP lúc này. Vui lòng thử lại.'
                };
                return;
            }

            state.coins = Number.isFinite(Number(data.coins)) ? Number(data.coins) : state.coins;
            state.isVip = data.isVip === true;
            state.vipUntil = data.vipUntil || null;
            if (typeof data.isAdmin === 'boolean') state.isAdmin = data.isAdmin;
            if (data.accountRole) state.accountRole = data.accountRole;
            state.selectedPlanId = null;

            const expiryStr = formatExpiry(state.vipUntil);
            state.statusMessage = {
                type: 'success',
                text: `Đổi thành công ${plan.label}! VIP có hiệu lực đến ${expiryStr}.`
            };

            renderRoleBadge();
            window.dispatchEvent(new CustomEvent('beos:vip-changed', {
                detail: { isVip: state.isVip, vipUntil: state.vipUntil, accountRole: state.accountRole }
            }));
            if (typeof state.onBalanceUpdate === 'function') {
                state.onBalanceUpdate(state.coins);
            }
        } catch {
            state.statusMessage = {
                type: 'error',
                text: 'Lỗi kết nối máy chủ khi đổi VIP. Vui lòng thử lại.'
            };
        } finally {
            state.isExchanging = false;
            renderExchangeView();
        }
    }

    async function handleConfirmCancelVip() {
        if (state.isCancelling || state.isExchanging) return;
        if (typeof state.getToken !== 'function') {
            state.infoMessage = { type: 'error', text: 'Vui lòng đăng nhập để thực hiện thao tác.' };
            state.statusMessage = state.infoMessage;
            renderExchangeView();
            return;
        }

        state.isCancelling = true;
        state.infoMessage = null;
        state.statusMessage = null;
        renderExchangeView();

        try {
            const token = await state.getToken();
            if (!token) {
                const msg = { type: 'error', text: 'Vui lòng đăng nhập để thực hiện thao tác.' };
                state.infoMessage = msg;
                state.statusMessage = msg;
                return;
            }

            const res = await fetch('/api/giftcode/cancel-vip', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify({})
            });
            const data = await res.json().catch(() => ({}));

            if (!res.ok || !data.ok) {
                const msg = {
                    type: 'error',
                    text: data.error || 'Không thể xóa VIP lúc này. Vui lòng thử lại.'
                };
                state.infoMessage = msg;
                state.statusMessage = msg;
                return;
            }

            state.isVip = false;
            state.vipUntil = null;
            if (typeof data.isAdmin === 'boolean') state.isAdmin = data.isAdmin;
            state.accountRole = data.accountRole || (state.isAdmin ? 'TEACHER' : 'STUDENT');
            state.confirmingCancel = false;
            if (Number.isFinite(Number(data.coins))) state.coins = Number(data.coins);

            const msg = {
                type: 'success',
                text: 'Đã xóa trạng thái VIP thành công. Không hoàn lại coins cho thời hạn đã mất.'
            };
            state.infoMessage = msg;
            state.statusMessage = msg;

            renderRoleBadge();
            window.dispatchEvent(new CustomEvent('beos:vip-changed', {
                detail: { isVip: false, vipUntil: null, accountRole: state.accountRole }
            }));
            if (typeof state.onBalanceUpdate === 'function') {
                state.onBalanceUpdate(state.coins);
            }
        } catch {
            const msg = {
                type: 'error',
                text: 'Lỗi kết nối máy chủ khi xóa VIP. Vui lòng thử lại.'
            };
            state.infoMessage = msg;
            state.statusMessage = msg;
        } finally {
            state.isCancelling = false;
            renderExchangeView();
        }
    }

    function initUtilityDrawerToggle() {
        const utilityBox = document.getElementById('utility-drawer-box');
        const utilityToggle = document.getElementById('utility-drawer-toggle');
        if (!utilityBox || !utilityToggle || utilityToggle.dataset.beosBound === '1') return;
        utilityToggle.dataset.beosBound = '1';
        utilityToggle.addEventListener('click', () => {
            const isOpen = utilityBox.classList.toggle('open');
            utilityToggle.setAttribute('aria-expanded', String(isOpen));
        });
    }

    function initVipModal() {
        injectStyles();
        initUtilityDrawerToggle();
        if (dom.initialized) return;

        const backdrop = document.getElementById('vip-modal-backdrop');
        const modal = backdrop ? backdrop.querySelector('.vip-modal') : null;
        if (!backdrop || !modal) return;

        dom.backdrop = backdrop;
        dom.modal = modal;

        const featureList = modal.querySelector('.vip-feature-list');
        const actions = modal.querySelector('.vip-modal-actions');

        // Active VIP expiry banner + cancel VIP action (visible in both info and exchange views)
        const statusBanner = document.createElement('div');
        statusBanner.className = 'vip-active-banner';
        statusBanner.hidden = true;
        if (featureList) {
            modal.insertBefore(statusBanner, featureList);
        }
        dom.statusBanner = statusBanner;

        // Inline warning confirmation box for Cancel VIP
        const cancelConfirmBox = document.createElement('div');
        cancelConfirmBox.className = 'vip-cancel-confirm';
        cancelConfirmBox.hidden = true;

        const warningRow = document.createElement('div');
        warningRow.className = 'vip-cancel-warning';
        const warnIcon = document.createElement('i');
        warnIcon.className = 'fa-solid fa-triangle-exclamation';
        const warnText = document.createElement('span');
        warnText.textContent = 'Cảnh báo: Khi xóa VIP, toàn bộ thời hạn VIP còn lại sẽ bị mất và KHÔNG được hoàn lại coins. Bạn có chắc chắn muốn xóa VIP không?';
        warningRow.appendChild(warnIcon);
        warningRow.appendChild(warnText);

        const cancelActions = document.createElement('div');
        cancelActions.className = 'vip-cancel-confirm-actions';
        const keepVipBtn = document.createElement('button');
        keepVipBtn.type = 'button';
        keepVipBtn.className = 'vip-cancel-keep';
        keepVipBtn.textContent = 'Giữ VIP';
        keepVipBtn.addEventListener('click', () => {
            if (state.isCancelling) return;
            state.confirmingCancel = false;
            renderExchangeView();
        });
        const confirmCancelVipBtn = document.createElement('button');
        confirmCancelVipBtn.type = 'button';
        confirmCancelVipBtn.className = 'vip-cancel-danger';
        confirmCancelVipBtn.textContent = 'Xác nhận xóa VIP';
        confirmCancelVipBtn.addEventListener('click', handleConfirmCancelVip);
        cancelActions.appendChild(keepVipBtn);
        cancelActions.appendChild(confirmCancelVipBtn);

        cancelConfirmBox.appendChild(warningRow);
        cancelConfirmBox.appendChild(cancelActions);
        if (featureList) {
            modal.insertBefore(cancelConfirmBox, featureList);
        }
        dom.cancelConfirmBox = cancelConfirmBox;

        // Status feedback for info view (e.g. after cancelling VIP)
        const infoFeedback = document.createElement('div');
        infoFeedback.className = 'vip-exchange-feedback';
        infoFeedback.hidden = true;
        infoFeedback.setAttribute('role', 'status');
        infoFeedback.setAttribute('aria-live', 'polite');
        if (featureList) {
            modal.insertBefore(infoFeedback, featureList);
        }
        dom.infoFeedback = infoFeedback;

        dom.infoSections = [featureList, actions].filter(Boolean);

        // Build inline exchange panel
        const panel = document.createElement('div');
        panel.className = 'vip-exchange-panel';
        panel.hidden = true;

        const bar = document.createElement('div');
        bar.className = 'vip-exchange-bar';

        const backBtn = document.createElement('button');
        backBtn.type = 'button';
        backBtn.className = 'vip-back-btn';
        const backIcon = document.createElement('i');
        backIcon.className = 'fa-solid fa-arrow-left';
        const backLabel = document.createElement('span');
        backLabel.textContent = 'Quay lại';
        backBtn.appendChild(backIcon);
        backBtn.appendChild(backLabel);
        backBtn.addEventListener('click', () => {
            if (state.isExchanging) return;
            state.view = 'info';
            state.selectedPlanId = null;
            state.statusMessage = null;
            renderExchangeView();
        });

        const balChip = document.createElement('div');
        balChip.className = 'vip-balance-chip';
        const balIcon = document.createElement('i');
        balIcon.className = 'fa-solid fa-coins';
        const balSpan = document.createElement('span');
        balSpan.textContent = `${formatCoins(state.coins)} coins`;
        balChip.appendChild(balIcon);
        balChip.appendChild(balSpan);
        dom.exchangeBalance = balSpan;

        bar.appendChild(backBtn);
        bar.appendChild(balChip);

        const expiryNote = document.createElement('div');
        expiryNote.className = 'vip-exchange-note';
        dom.exchangeExpiry = expiryNote;

        const planList = document.createElement('div');
        planList.className = 'vip-plan-list';
        dom.planList = planList;

        const confirmBox = document.createElement('div');
        confirmBox.className = 'vip-confirm-box';
        confirmBox.hidden = true;

        const confirmText = document.createElement('div');
        confirmText.className = 'vip-confirm-text';
        dom.confirmText = confirmText;

        const confirmActions = document.createElement('div');
        confirmActions.className = 'vip-confirm-actions';

        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'vip-confirm-cancel';
        cancelBtn.textContent = 'Hủy';
        cancelBtn.addEventListener('click', () => {
            if (state.isExchanging) return;
            state.selectedPlanId = null;
            renderExchangeView();
        });
        dom.cancelBtn = cancelBtn;

        const confirmBtn = document.createElement('button');
        confirmBtn.type = 'button';
        confirmBtn.className = 'vip-confirm-submit';
        confirmBtn.textContent = 'Xác nhận đổi';
        confirmBtn.addEventListener('click', handleConfirmExchange);
        dom.confirmBtn = confirmBtn;

        confirmActions.appendChild(cancelBtn);
        confirmActions.appendChild(confirmBtn);
        confirmBox.appendChild(confirmText);
        confirmBox.appendChild(confirmActions);
        dom.confirmBox = confirmBox;

        const feedback = document.createElement('div');
        feedback.className = 'vip-exchange-feedback';
        feedback.hidden = true;
        feedback.setAttribute('role', 'status');
        feedback.setAttribute('aria-live', 'polite');
        dom.feedback = feedback;

        panel.appendChild(bar);
        panel.appendChild(expiryNote);
        panel.appendChild(planList);
        panel.appendChild(confirmBox);
        panel.appendChild(feedback);

        modal.appendChild(panel);
        dom.exchangePanel = panel;
        dom.initialized = true;

        // Wire any "Đổi coins" trigger buttons inside the modal
        modal.querySelectorAll('[data-vip-exchange-open]').forEach((btn) => {
            btn.addEventListener('click', () => {
                state.view = 'exchange';
                state.selectedPlanId = null;
                state.confirmingCancel = false;
                state.statusMessage = null;
                state.infoMessage = null;
                renderExchangeView();
            });
        });

        // Reset modal back to info view when closed
        const observer = new MutationObserver(() => {
            if (!backdrop.classList.contains('open') && !state.isExchanging && !state.isCancelling) {
                state.view = 'info';
                state.selectedPlanId = null;
                state.confirmingCancel = false;
                state.statusMessage = null;
                state.infoMessage = null;
                renderExchangeView();
            }
        });
        observer.observe(backdrop, { attributes: true, attributeFilter: ['class'] });

        renderExchangeView();
    }

    window.BeosVipUI = {
        applyAccountState(payload = {}) {
            if (typeof payload.coins === 'number' && Number.isFinite(payload.coins)) {
                state.coins = payload.coins;
            }
            if (typeof payload.isAdmin === 'boolean') state.isAdmin = payload.isAdmin;
            if (typeof payload.isVip === 'boolean') state.isVip = payload.isVip;
            if (payload.vipUntil !== undefined) state.vipUntil = payload.vipUntil || null;
            if (payload.accountRole) {
                state.accountRole = payload.accountRole;
            } else {
                state.accountRole = state.isAdmin ? 'TEACHER' : state.isVip ? 'VIP' : 'STUDENT';
            }
            if (typeof payload.getToken === 'function') state.getToken = payload.getToken;
            if (typeof payload.onBalanceUpdate === 'function') state.onBalanceUpdate = payload.onBalanceUpdate;

            initVipModal();
            renderRoleBadge();
            renderExchangeView();
            window.dispatchEvent(new CustomEvent('beos:vip-changed', {
                detail: { isVip: state.isVip, vipUntil: state.vipUntil, accountRole: state.accountRole }
            }));
        },
        setCoins(val) {
            if (Number.isFinite(Number(val))) {
                state.coins = Number(val);
                if (dom.initialized) renderExchangeView();
            }
        },
        clearAccountState() {
            state.coins = 0;
            state.isAdmin = false;
            state.isVip = false;
            state.vipUntil = null;
            state.accountRole = null;
            state.getToken = null;
            state.selectedPlanId = null;
            state.confirmingCancel = false;
            state.view = 'info';
            state.statusMessage = null;
            state.infoMessage = null;
            renderRoleBadge();
            if (dom.initialized) renderExchangeView();
            window.dispatchEvent(new CustomEvent('beos:vip-changed', {
                detail: { isVip: false, vipUntil: null, accountRole: null }
            }));
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initVipModal);
    } else {
        initVipModal();
    }
})();
