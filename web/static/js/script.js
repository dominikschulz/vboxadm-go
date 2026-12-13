document.addEventListener('DOMContentLoaded', () => {
    // --- 1. Theme Switcher (Light / Dark with localStorage + system fallback) ---
    const themeToggleBtn = document.getElementById('theme-toggle');
    const darkMediaQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

    const getEffectiveTheme = () => {
        const explicit = document.documentElement.getAttribute('data-theme');
        if (explicit === 'dark' || explicit === 'light') {
            return explicit;
        }
        return darkMediaQuery && darkMediaQuery.matches ? 'dark' : 'light';
    };

    const syncThemeButton = () => {
        if (!themeToggleBtn) return;
        const current = getEffectiveTheme();
        const lightLabel = themeToggleBtn.getAttribute('data-label-light') || 'Light';
        const darkLabel = themeToggleBtn.getAttribute('data-label-dark') || 'Dark';
        if (current === 'dark') {
            themeToggleBtn.textContent = `\u2600 ${lightLabel}`;
        } else {
            themeToggleBtn.textContent = `\u263E ${darkLabel}`;
        }
    };

    if (themeToggleBtn) {
        syncThemeButton();
        themeToggleBtn.addEventListener('click', () => {
            const next = getEffectiveTheme() === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            try {
                localStorage.setItem('vboxadm-theme', next);
            } catch (_) {
                // Ignore storage errors.
            }
            syncThemeButton();
        });
    }

    if (darkMediaQuery && typeof darkMediaQuery.addEventListener === 'function') {
        darkMediaQuery.addEventListener('change', () => {
            syncThemeButton();
        });
    }

    // --- 2. Dismissible Alert Banners ---
    document.querySelectorAll('[data-dismiss="alert"]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const alertBox = btn.closest('.alert');
            if (alertBox) {
                alertBox.remove();
            }
        });
    });

    // --- 3. Confirmation Dialogs (data-confirm & .delete-form) ---
    document.querySelectorAll('form[data-confirm], form.delete-form').forEach((form) => {
        form.addEventListener('submit', (event) => {
            const msg = form.getAttribute('data-confirm') ||
                'Are you sure you want to delete this item? This action cannot be undone.';
            if (!window.confirm(msg)) {
                event.preventDefault();
            }
        });
    });

    // --- 4. Auto-Submit Filter & Language Dropdowns ---
    document.querySelectorAll('select[data-autosubmit="true"]').forEach((sel) => {
        sel.addEventListener('change', () => {
            if (sel.form) {
                sel.form.submit();
            }
        });
    });

    // --- 5. Responsive Table Labels ---
    document.querySelectorAll('table').forEach((table) => {
        const headers = Array.from(table.querySelectorAll('thead th')).map((th) => th.textContent.trim());
        table.querySelectorAll('tbody tr').forEach((row) => {
            const cells = row.querySelectorAll('td');
            cells.forEach((cell, index) => {
                if (cell.classList.contains('empty-state') || cell.hasAttribute('colspan')) {
                    return;
                }
                if (headers[index] && !cell.hasAttribute('data-label')) {
                    cell.setAttribute('data-label', headers[index]);
                }
            });
        });
    });

    // --- 6. Mailbox Form: Password Show/Hide, Strong Generator, Confirmation & Vacation Toggle ---
    const passwordInput = document.getElementById('password');
    const confirmInput = document.getElementById('password_confirm');
    const togglePwBtn = document.getElementById('toggle-password-btn');
    const generatePwBtn = document.getElementById('generate-password-btn');
    const copyPwBtn = document.getElementById('copy-password-btn');

    const setPasswordVisibility = (visible) => {
        const type = visible ? 'text' : 'password';
        if (passwordInput) passwordInput.type = type;
        if (confirmInput) confirmInput.type = type;
        if (togglePwBtn) {
            const showLabel = togglePwBtn.getAttribute('data-label-show') || 'Show';
            const hideLabel = togglePwBtn.getAttribute('data-label-hide') || 'Hide';
            togglePwBtn.textContent = visible ? hideLabel : showLabel;
            togglePwBtn.setAttribute('aria-pressed', visible ? 'true' : 'false');
        }
    };

    if (togglePwBtn) {
        togglePwBtn.addEventListener('click', () => {
            const isHidden = passwordInput && passwordInput.type === 'password';
            setPasswordVisibility(Boolean(isHidden));
        });
    }

    const validatePasswordMatch = () => {
        if (!passwordInput || !confirmInput) return;
        if ((passwordInput.value !== '' || confirmInput.value !== '') && passwordInput.value !== confirmInput.value) {
            const mismatchMsg = confirmInput.getAttribute('data-mismatch-error') || 'Passwords do not match.';
            confirmInput.setCustomValidity(mismatchMsg);
        } else {
            confirmInput.setCustomValidity('');
        }
    };

    if (passwordInput && confirmInput) {
        passwordInput.addEventListener('input', validatePasswordMatch);
        confirmInput.addEventListener('input', validatePasswordMatch);
    }

    const randomChar = (charset) => {
        const maxValid = 256 - (256 % charset.length);
        const buf = new Uint8Array(1);
        while (true) {
            window.crypto.getRandomValues(buf);
            if (buf[0] < maxValid) {
                return charset[buf[0] % charset.length];
            }
        }
    };

    const generateStrongPassword = (length = 20) => {
        const lowers = 'abcdefghijkmnopqrstuvwxyz';
        const uppers = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        const digits = '23456789';
        const symbols = '!@#$%^&*-_=+?';
        const all = lowers + uppers + digits + symbols;

        const chars = [
            randomChar(lowers),
            randomChar(uppers),
            randomChar(digits),
            randomChar(symbols),
        ];
        while (chars.length < length) {
            chars.push(randomChar(all));
        }
        // Fisher-Yates shuffle using CSPRNG.
        for (let i = chars.length - 1; i > 0; i -= 1) {
            const randBuf = new Uint32Array(1);
            window.crypto.getRandomValues(randBuf);
            const j = randBuf[0] % (i + 1);
            [chars[i], chars[j]] = [chars[j], chars[i]];
        }
        return chars.join('');
    };

    if (generatePwBtn && passwordInput) {
        generatePwBtn.addEventListener('click', () => {
            const generated = generateStrongPassword(20);
            passwordInput.value = generated;
            if (confirmInput) {
                confirmInput.value = generated;
            }
            validatePasswordMatch();
            setPasswordVisibility(true);
            if (copyPwBtn) {
                copyPwBtn.hidden = false;
                copyPwBtn.textContent = copyPwBtn.getAttribute('data-label-copy') || 'Copy';
            }
        });
    }

    if (copyPwBtn && passwordInput) {
        copyPwBtn.addEventListener('click', async () => {
            if (!passwordInput.value || !navigator.clipboard) return;
            try {
                await navigator.clipboard.writeText(passwordInput.value);
                const copyLabel = copyPwBtn.getAttribute('data-label-copy') || 'Copy';
                const copiedLabel = copyPwBtn.getAttribute('data-label-copied') || 'Copied!';
                copyPwBtn.textContent = copiedLabel;
                window.setTimeout(() => {
                    copyPwBtn.textContent = copyLabel;
                }, 2000);
            } catch (_) {
                // Clipboard write unavailable.
            }
        });
    }

    // Vacation fieldset toggle, date range validation & OOO Draft Assistant
    const vacationCheckbox = document.getElementById('vacation_is_on');
    const vacationFieldset = document.getElementById('vacation-fieldset');
    const vacationDetails = document.getElementById('vacation-details');
    const vacationStart = document.getElementById('vacation_start_date');
    const vacationEnd = document.getElementById('vacation_end_date');
    const vacationSubject = document.getElementById('vacation_subject');
    const vacationBody = document.getElementById('vacation_body');

    const syncVacationSection = () => {
        if (!vacationCheckbox || !vacationFieldset || !vacationDetails) return;
        const enabled = vacationCheckbox.checked;
        vacationFieldset.classList.toggle('is-enabled', enabled);
        vacationDetails.classList.toggle('is-collapsed', !enabled);
    };

    if (vacationCheckbox) {
        syncVacationSection();
        vacationCheckbox.addEventListener('change', syncVacationSection);
    }

    const validateVacationDates = () => {
        if (!vacationStart || !vacationEnd) return;
        if (vacationStart.value && vacationEnd.value && vacationEnd.value < vacationStart.value) {
            const errMsg = vacationEnd.getAttribute('data-date-error') ||
                'Vacation end date must be on or after the start date.';
            vacationEnd.setCustomValidity(errMsg);
        } else {
            vacationEnd.setCustomValidity('');
        }
    };

    if (vacationStart && vacationEnd) {
        vacationStart.addEventListener('change', validateVacationDates);
        vacationEnd.addEventListener('change', validateVacationDates);
    }

    // --- 7. Config-Gated Vacation Out-of-Office Draft Assistant ---
    const draftBtn = document.getElementById('vacation-draft-btn');
    const draftErrorBox = document.getElementById('vacation-draft-error');

    if (draftBtn) {
        draftBtn.addEventListener('click', async () => {
            const toneEl = document.getElementById('vacation-draft-tone');
            const langEl = document.getElementById('vacation-draft-lang');
            const contactEl = document.getElementById('vacation-draft-contact');
            const nameEl = document.getElementById('name');

            const idleLabel = draftBtn.getAttribute('data-label-idle') || 'Draft Message';
            const busyLabel = draftBtn.getAttribute('data-label-busy') || 'Drafting...';
            const defaultErr = (draftErrorBox && draftErrorBox.getAttribute('data-default-error')) ||
                'Could not generate out-of-office draft.';

            if (draftErrorBox) {
                draftErrorBox.textContent = '';
                draftErrorBox.hidden = true;
            }
            draftBtn.disabled = true;
            draftBtn.textContent = busyLabel;

            try {
                const resp = await window.fetch('/api/vacation/draft', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json',
                        Accept: 'application/json',
                    },
                    body: JSON.stringify({
                        tone: toneEl ? toneEl.value : 'formal',
                        language: langEl ? langEl.value : 'en',
                        start_date: vacationStart ? vacationStart.value : '',
                        end_date: vacationEnd ? vacationEnd.value : '',
                        name: nameEl ? nameEl.value : '',
                        contact: contactEl ? contactEl.value : '',
                    }),
                });
                const data = await resp.json();
                if (!resp.ok || !data || !data.ok) {
                    throw new Error((data && data.error) || defaultErr);
                }
                if (vacationSubject && data.subject) {
                    vacationSubject.value = data.subject;
                }
                if (vacationBody && data.body) {
                    vacationBody.value = data.body;
                }
                if (vacationCheckbox && !vacationCheckbox.checked) {
                    vacationCheckbox.checked = true;
                    syncVacationSection();
                }
            } catch (err) {
                if (draftErrorBox) {
                    draftErrorBox.textContent = (err && err.message) || defaultErr;
                    draftErrorBox.hidden = false;
                }
            } finally {
                draftBtn.disabled = false;
                draftBtn.textContent = idleLabel;
            }
        });
    }

    // --- 8. Generic Copy-to-Clipboard Buttons (App Passwords, Recovery Codes) ---
    document.querySelectorAll('[data-copy-target]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const targetId = btn.getAttribute('data-copy-target');
            const targetEl = targetId ? document.getElementById(targetId) : null;
            if (!targetEl || !navigator.clipboard) return;
            const text = targetEl.textContent ? targetEl.textContent.trim() : '';
            if (!text) return;
            try {
                await navigator.clipboard.writeText(text);
                const copyLabel = btn.getAttribute('data-label-copy') || 'Copy';
                const copiedLabel = btn.getAttribute('data-label-copied') || 'Copied!';
                btn.textContent = copiedLabel;
                window.setTimeout(() => {
                    btn.textContent = copyLabel;
                }, 2000);
            } catch (_) {
                // Clipboard unavailable.
            }
        });
    });

    // --- 9. Per-Domain DNS Security Health Checker ---
    const dnsPanel = document.getElementById('dns-health-panel');
    const dnsTitle = document.getElementById('dns-health-title');
    const dnsBody = document.getElementById('dns-health-body');
    const dnsClose = document.getElementById('dns-health-close');

    if (dnsClose && dnsPanel) {
        dnsClose.addEventListener('click', () => {
            dnsPanel.hidden = true;
        });
    }

    const statusBadgeClass = (status) => {
        if (status === 'pass') return 'badge badge-success';
        if (status === 'warn') return 'badge badge-warning';
        return 'badge badge-danger';
    };

    const statusBadgeText = (status) => {
        if (!dnsPanel) return status;
        if (status === 'pass') return dnsPanel.getAttribute('data-label-pass') || 'Pass';
        if (status === 'warn') return dnsPanel.getAttribute('data-label-warn') || 'Warn';
        return dnsPanel.getAttribute('data-label-missing') || 'Missing';
    };

    document.querySelectorAll('.dns-check-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
            if (!dnsPanel || !dnsBody || !dnsTitle) return;
            const domainID = btn.getAttribute('data-domain-id');
            const domainName = btn.getAttribute('data-domain-name') || '';
            const checkingMsg = dnsPanel.getAttribute('data-label-checking') || 'Checking DNS records...';
            const errMsg = dnsPanel.getAttribute('data-label-error') || 'DNS check failed.';

            dnsTitle.textContent = `DNS Security: ${domainName}`;
            dnsBody.textContent = checkingMsg;
            dnsPanel.hidden = false;
            dnsPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

            btn.disabled = true;
            try {
                const resp = await window.fetch(`/domains/dns-check/${encodeURIComponent(domainID)}`, {
                    method: 'GET',
                    credentials: 'same-origin',
                    headers: { Accept: 'application/json' },
                });
                const data = await resp.json();
                if (!resp.ok || !data || !Array.isArray(data.checks)) {
                    throw new Error((data && data.error) || errMsg);
                }

                dnsBody.textContent = '';
                const list = document.createElement('div');
                list.className = 'dns-checks-list';

                data.checks.forEach((chk) => {
                    const card = document.createElement('div');
                    card.className = `dns-check-item dns-check-${chk.status || 'missing'}`;

                    const header = document.createElement('div');
                    header.className = 'dns-check-header';

                    const nameEl = document.createElement('strong');
                    nameEl.textContent = chk.name || '';
                    const badge = document.createElement('span');
                    badge.className = statusBadgeClass(chk.status);
                    badge.textContent = statusBadgeText(chk.status);

                    header.appendChild(nameEl);
                    header.appendChild(badge);
                    card.appendChild(header);

                    if (chk.detail) {
                        const detailEl = document.createElement('p');
                        detailEl.className = 'dns-check-detail';
                        detailEl.textContent = chk.detail;
                        card.appendChild(detailEl);
                    }
                    if (Array.isArray(chk.records) && chk.records.length > 0) {
                        const pre = document.createElement('pre');
                        pre.className = 'dns-check-records';
                        pre.textContent = chk.records.join('\n');
                        card.appendChild(pre);
                    }
                    if (chk.hint) {
                        const hintEl = document.createElement('small');
                        hintEl.className = 'text-muted dns-check-hint';
                        hintEl.textContent = chk.hint;
                        card.appendChild(hintEl);
                    }
                    list.appendChild(card);
                });
                dnsBody.appendChild(list);
            } catch (err) {
                dnsBody.textContent = '';
                const alertEl = document.createElement('div');
                alertEl.className = 'alert alert-danger';
                alertEl.textContent = (err && err.message) || errMsg;
                dnsBody.appendChild(alertEl);
            } finally {
                btn.disabled = false;
            }
        });
    });
});
