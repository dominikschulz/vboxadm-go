(() => {
    try {
        const saved = localStorage.getItem('vboxadm-theme');
        if (saved === 'dark' || saved === 'light') {
            document.documentElement.setAttribute('data-theme', saved);
        }
    } catch (_) {
        // Ignore storage errors in restricted browser contexts.
    }
})();
