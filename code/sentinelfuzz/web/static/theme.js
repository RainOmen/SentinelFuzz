// Runs before first paint so a saved theme never flashes.
(function () {
    try {
        const saved = localStorage.getItem('sf-theme');
        if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
    } catch (_) { /* storage blocked: fall back to the system theme */ }
})();
