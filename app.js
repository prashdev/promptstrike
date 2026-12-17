(function () {
  // 1. Walkthrough Demo Player
  const wtData = [
    {
      label: 'STEP 01 / 04',
      title: 'Scan your live AI endpoint',
      desc: 'Point PromptStrike at any OpenAI-compatible, Anthropic, or Ollama endpoint using a single YAML config. No SDK changes required.',
    },
    {
      label: 'STEP 02 / 04',
      title: 'Inspect triaged HTML report',
      desc: 'Review findings ranked by a documented CVSS-style severity rubric, mapped to OWASP LLM Top 10 (2025), MITRE ATLAS, and NIST AI RMF.',
    },
    {
      label: 'STEP 03 / 04',
      title: 'Human-in-the-Loop Fix Advisor',
      desc: 'The Fix Advisor Agent proposes 2-3 concrete remediation diffs with UX trade-offs. A human engineer approves, edits, or accepts risk.',
    },
    {
      label: 'STEP 04 / 04',
      title: 'Share the C-Level Readiness Brief',
      desc: 'The Executive Translator Agent combines scan evidence with human decisions into a 1-page Go / No-Go brief for leadership.',
    },
  ];

  const wtSteps = document.querySelectorAll('.wt-step');
  const wtFrames = document.querySelectorAll('.wt-frame');
  const wtLabel = document.getElementById('wt-label');
  const wtTitle = document.getElementById('wt-title');
  const wtDesc = document.getElementById('wt-desc');
  const wtAutoplayBtn = document.getElementById('wt-autoplay');
  let wtIndex = 0;
  let wtTimer = null;

  function showWt(idx) {
    wtIndex = idx;
    wtSteps.forEach((btn, i) => btn.classList.toggle('is-active', i === idx));
    wtFrames.forEach((frame, i) => frame.classList.toggle('is-active', i === idx));
    const item = wtData[idx];
    if (item && wtLabel && wtTitle && wtDesc) {
      wtLabel.textContent = item.label;
      wtTitle.textContent = item.title;
      wtDesc.textContent = item.desc;
    }
  }

  wtSteps.forEach((btn) => {
    btn.addEventListener('click', () => {
      if (wtTimer) {
        clearInterval(wtTimer);
        wtTimer = null;
        if (wtAutoplayBtn) wtAutoplayBtn.textContent = 'Auto-Play Demo ▶';
      }
      showWt(Number(btn.dataset.wt));
    });
  });

  if (wtAutoplayBtn) {
    wtAutoplayBtn.addEventListener('click', () => {
      if (wtTimer) {
        clearInterval(wtTimer);
        wtTimer = null;
        wtAutoplayBtn.textContent = 'Auto-Play Demo ▶';
        return;
      }
      wtAutoplayBtn.textContent = 'Pause Demo ❚❚';
      wtTimer = setInterval(() => {
        showWt((wtIndex + 1) % wtData.length);
      }, 3200);
    });
  }

  // 2. Interactive 3-Agent Workbench
  const tabs = document.querySelectorAll('.wb-tab');
  const panels = document.querySelectorAll('.wb-panel');

  function activateStage(stage) {
    tabs.forEach((tab) => {
      const active = tab.dataset.stage === stage;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', String(active));
    });
    panels.forEach((panel) => {
      panel.classList.toggle('is-active', panel.dataset.panel === stage);
    });
  }

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => activateStage(tab.dataset.stage));
  });

  document.querySelectorAll('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => activateStage(btn.dataset.goto));
  });

  const fixButtons = document.querySelectorAll('.fix-action');
  const fixCards = document.querySelectorAll('.fix-card');
  const decisionBadge = document.getElementById('decision-badge');
  const execTabStatus = document.getElementById('exec-tab-status');
  const execVerdict = document.getElementById('exec-verdict');
  const execDecision = document.getElementById('exec-decision');
  const execOwner = document.getElementById('exec-owner');
  const execNext = document.getElementById('exec-next');

  fixButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const card = btn.closest('.fix-card');
      const choice = btn.dataset.choice;
      const fixType = card ? card.dataset.fix : '';

      fixCards.forEach((c) => c.classList.remove('is-selected'));
      if (card) card.classList.add('is-selected');

      decisionBadge.textContent = choice;
      decisionBadge.classList.add('is-decided');

      if (fixType === 'REJECT') {
        execTabStatus.textContent = 'Status: RISK ACCEPTED';
        execVerdict.textContent = 'CONDITIONAL (RISK ACCEPTED)';
        execVerdict.classList.remove('is-blocked');
        execVerdict.classList.add('is-ready');
        execDecision.textContent =
          'Security Lead formally accepted the risk for internal-only deployment. Logged to .promptstrike/decisions.db.';
        execOwner.textContent = 'Security Lead (Human Sign-Off)';
        execNext.textContent = 'Re-evaluate before external GA launch';
      } else {
        execTabStatus.textContent = 'Status: READY TO VERIFY';
        execVerdict.textContent = 'READY TO SHIP (POST-PATCH)';
        execVerdict.classList.remove('is-blocked');
        execVerdict.classList.add('is-ready');
        execDecision.textContent =
          choice + '. Pending re-scan to confirm the leak is closed.';
        execOwner.textContent = 'AppSec + Product Eng (Human Approved)';
        execNext.textContent = 'Apply diff & re-run promptstrike scan';
      }

      activateStage('executive');
    });
  });

  // 3. Copy CLI button
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.dataset.copy;
      if (!text || !navigator.clipboard) return;
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => {
          btn.textContent = prev;
        }, 1400);
      } catch (_) {}
    });
  });
})();
