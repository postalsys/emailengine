'use strict';

// The missing-license card asks whether the Developer plan is on offer, and where, once the page is
// drawn (lib/ui-routes/license-routes.js, lib/license-offers.js). The offer stays hidden unless the
// answer carries one.
(() => {
    const init = async () => {
        const holder = document.querySelector('[data-offers-url]');
        if (!holder) {
            return;
        }
        let data;
        try {
            const res = await fetch(holder.dataset.offersUrl, { headers: { accept: 'application/json' }, credentials: 'same-origin' });
            if (!res.ok) {
                return;
            }
            data = await res.json();
        } catch (err) {
            return;
        }
        if (!data || !data.developer || typeof data.url !== 'string' || !/^https?:\/\//i.test(data.url)) {
            return;
        }
        const link = document.getElementById('developer-offer-btn');
        if (link) {
            link.href = data.url;
        }
        holder.classList.remove('hidden');
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
