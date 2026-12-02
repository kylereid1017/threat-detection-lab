(function () {
  "use strict";

  function initLabGuide() {
    var dataEl = document.getElementById("lab-guide-data");
    if (!dataEl || !document.body) return;

    var cfg;
    try {
      cfg = JSON.parse(dataEl.textContent);
    } catch (err) {
      return;
    }

    var isHidden = true;
    var hasProgressive = Boolean(
      (cfg.hideInOverview && cfg.hideInOverview.length) ||
      (cfg.foldInOverview && cfg.foldInOverview.length)
    );
    var currentMode = "overview";

    // Remove redundant legacy top back-links when the unified shell bar renders
    var legacy = document.querySelectorAll("[data-lab-legacy-back], a.back-link");
    legacy.forEach(function (el) {
      if (el.parentNode) el.parentNode.removeChild(el);
    });

    // Architectural topbar
    var topbar = document.createElement("nav");
    topbar.className = "lab-topbar";
    topbar.setAttribute("aria-label", "Lab navigation");

    var left = document.createElement("div");
    left.className = "lab-topbar-left";

    if (cfg.home) {
      var homeLink = document.createElement("a");
      homeLink.className = "lab-topbar-home";
      homeLink.href = cfg.home;
      homeLink.textContent = "\u2190 LAB INDEX";
      left.appendChild(homeLink);
    } else {
      var hubTitle = document.createElement("span");
      hubTitle.className = "lab-topbar-home";
      hubTitle.textContent = "THREAT DETECTION LAB";
      left.appendChild(hubTitle);
    }

    if (cfg.badge) {
      var sep = document.createElement("span");
      sep.className = "lab-topbar-sep";
      sep.setAttribute("aria-hidden", "true");
      left.appendChild(sep);

      var badge = document.createElement("span");
      badge.className = "lab-topbar-badge";
      badge.textContent = cfg.badge;
      left.appendChild(badge);
    }

    if (cfg.title && cfg.home) {
      var pageTitle = document.createElement("span");
      pageTitle.className = "lab-topbar-title";
      pageTitle.textContent = cfg.title;
      left.appendChild(pageTitle);
    }

    var right = document.createElement("div");
    right.className = "lab-topbar-right";

    var btnOverview = null;
    var btnTechnical = null;
    if (hasProgressive) {
      var modeSwitch = document.createElement("div");
      modeSwitch.className = "lab-mode-switch";
      modeSwitch.setAttribute("role", "group");
      modeSwitch.setAttribute("aria-label", "Detail level");

      btnOverview = document.createElement("button");
      btnOverview.type = "button";
      btnOverview.className = "lab-mode-btn";
      btnOverview.textContent = "Overview";
      btnOverview.setAttribute("aria-pressed", "true");

      btnTechnical = document.createElement("button");
      btnTechnical.type = "button";
      btnTechnical.className = "lab-mode-btn";
      btnTechnical.textContent = "Full Technical";
      btnTechnical.setAttribute("aria-pressed", "false");

      modeSwitch.appendChild(btnOverview);
      modeSwitch.appendChild(btnTechnical);
      right.appendChild(modeSwitch);
    }

    var toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "lab-topbar-btn";
    toggleBtn.textContent = "? GUIDE";
    toggleBtn.setAttribute("aria-expanded", "false");
    right.appendChild(toggleBtn);

    topbar.appendChild(left);
    topbar.appendChild(right);

    // On-demand 3-step guide drawer
    var guide = document.createElement("aside");
    guide.className = "lab-guide";
    guide.setAttribute("aria-label", "Quick start guide");
    guide.hidden = true;

    var head = document.createElement("div");
    head.className = "lab-guide-head";

    var headText = document.createElement("div");
    var heading = document.createElement("div");
    heading.className = "lab-guide-heading";
    heading.textContent = "QUICK START // 3 STEPS";
    headText.appendChild(heading);

    if (cfg.summary) {
      var sum = document.createElement("p");
      sum.className = "lab-guide-summary";
      sum.textContent = cfg.summary;
      headText.appendChild(sum);
    }

    var hideBtn = document.createElement("button");
    hideBtn.type = "button";
    hideBtn.className = "lab-guide-hide";
    hideBtn.textContent = "CLOSE \u00d7";

    head.appendChild(headText);
    head.appendChild(hideBtn);
    guide.appendChild(head);

    var stepsList = document.createElement("div");
    stepsList.className = "lab-guide-steps";
    (cfg.steps || []).slice(0, 3).forEach(function (stepText, idx) {
      var row = document.createElement("div");
      row.className = "lab-guide-step";

      var num = document.createElement("span");
      num.className = "lab-guide-num";
      num.textContent = "0" + String(idx + 1);

      var txt = document.createElement("span");
      txt.textContent = stepText;

      row.appendChild(num);
      row.appendChild(txt);
      stepsList.appendChild(row);
    });
    guide.appendChild(stepsList);

    var foot = document.createElement("div");
    foot.className = "lab-guide-foot";
    foot.textContent = "TIP: Hover or click any [?] badge on controls for inline notes.";
    guide.appendChild(foot);

    function setGuideHidden(nextHidden) {
      isHidden = nextHidden;
      guide.hidden = nextHidden;
      toggleBtn.setAttribute("aria-expanded", String(!nextHidden));
    }

    toggleBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      setGuideHidden(!isHidden);
    });
    hideBtn.addEventListener("click", function () {
      setGuideHidden(true);
    });

    document.body.insertBefore(guide, document.body.firstChild);
    document.body.insertBefore(topbar, guide);

    // Optional plain-English Intro Card for child artifacts
    if (cfg.intro && cfg.intro.headline) {
      var introWrap = document.createElement("div");
      introWrap.className = "lab-intro-wrap";

      var introCard = document.createElement("section");
      introCard.className = "lab-intro";
      introCard.setAttribute("aria-label", "Project overview");

      if (cfg.intro.kicker) {
        var kicker = document.createElement("div");
        kicker.className = "lab-intro-kicker";
        kicker.textContent = cfg.intro.kicker;
        introCard.appendChild(kicker);
      }

      var h1 = document.createElement("h1");
      h1.className = "lab-intro-h1";
      h1.textContent = cfg.intro.headline;
      introCard.appendChild(h1);

      if (cfg.intro.story) {
        var story = document.createElement("p");
        story.className = "lab-intro-story";
        story.textContent = cfg.intro.story;
        introCard.appendChild(story);
      }

      if (cfg.intro.takeaway || cfg.intro.tryIt) {
        var grid = document.createElement("div");
        grid.className = "lab-intro-grid";

        if (cfg.intro.takeaway) {
          var colA = document.createElement("div");
          var lblA = document.createElement("div");
          lblA.className = "lab-intro-lbl pine";
          lblA.textContent = "KEY TAKEAWAY";
          var valA = document.createElement("p");
          valA.className = "lab-intro-val";
          valA.textContent = cfg.intro.takeaway;
          colA.appendChild(lblA);
          colA.appendChild(valA);
          grid.appendChild(colA);
        }

        if (cfg.intro.tryIt) {
          var colB = document.createElement("div");
          var lblB = document.createElement("div");
          lblB.className = "lab-intro-lbl signal";
          lblB.textContent = "HOW TO TRY IT";
          var valB = document.createElement("p");
          valB.className = "lab-intro-val";
          valB.textContent = cfg.intro.tryIt;
          colB.appendChild(lblB);
          colB.appendChild(valB);
          grid.appendChild(colB);
        }

        introCard.appendChild(grid);
      }

      introWrap.appendChild(introCard);
      guide.insertAdjacentElement("afterend", introWrap);
    }

    // Progressive disclosure setup
    var overviewHiddenEls = [];
    (cfg.hideInOverview || []).forEach(function (sel) {
      try {
        document.querySelectorAll(sel).forEach(function (el) {
          overviewHiddenEls.push(el);
        });
      } catch (e) {}
    });

    var foldEntries = [];
    (cfg.foldInOverview || []).forEach(function (item) {
      if (!item || !item.selector || !item.label) return;
      var target = null;
      try {
        target = document.querySelector(item.selector);
      } catch (e) {
        return;
      }
      if (!target || !target.parentNode) return;

      var bar = document.createElement("button");
      bar.type = "button";
      bar.className = "lab-fold-bar";
      bar.setAttribute("aria-expanded", "false");

      var titleSpan = document.createElement("span");
      titleSpan.textContent = "+ Show " + item.label;
      var hintSpan = document.createElement("span");
      hintSpan.className = "lab-fold-hint";
      hintSpan.textContent = "TECHNICAL DETAIL";

      bar.appendChild(titleSpan);
      bar.appendChild(hintSpan);
      target.parentNode.insertBefore(bar, target);

      var entry = { el: target, bar: bar, titleSpan: titleSpan, label: item.label, expanded: false };
      foldEntries.push(entry);

      bar.addEventListener("click", function () {
        entry.expanded = !entry.expanded;
        if (entry.expanded) {
          entry.el.classList.remove("lab-folded-hidden");
          entry.titleSpan.textContent = "\u2212 Hide " + entry.label;
          entry.bar.setAttribute("aria-expanded", "true");
        } else {
          entry.el.classList.add("lab-folded-hidden");
          entry.titleSpan.textContent = "+ Show " + entry.label;
          entry.bar.setAttribute("aria-expanded", "false");
        }
      });
    });

    function applyMode(mode) {
      currentMode = mode;
      if (btnOverview && btnTechnical) {
        btnOverview.setAttribute("aria-pressed", String(mode === "overview"));
        btnTechnical.setAttribute("aria-pressed", String(mode === "technical"));
      }
      if (mode === "technical") {
        overviewHiddenEls.forEach(function (el) {
          el.classList.remove("lab-overview-hidden");
        });
        foldEntries.forEach(function (entry) {
          entry.el.classList.remove("lab-folded-hidden");
          entry.bar.hidden = true;
        });
      } else {
        overviewHiddenEls.forEach(function (el) {
          el.classList.add("lab-overview-hidden");
        });
        foldEntries.forEach(function (entry) {
          entry.expanded = false;
          entry.el.classList.add("lab-folded-hidden");
          entry.bar.hidden = false;
          entry.titleSpan.textContent = "+ Show " + entry.label;
          entry.bar.setAttribute("aria-expanded", "false");
        });
      }
    }

    if (hasProgressive) {
      applyMode("overview");
      btnOverview.addEventListener("click", function () {
        if (currentMode !== "overview") applyMode("overview");
      });
      btnTechnical.addEventListener("click", function () {
        if (currentMode !== "technical") applyMode("technical");
      });
    }

    // Floating viewport-clamped tooltip popover
    var pop = document.createElement("div");
    pop.id = "lab-tooltip-pop";
    pop.setAttribute("role", "tooltip");
    pop.hidden = true;
    document.body.appendChild(pop);

    var activeBadge = null;
    var pinnedByClick = false;

    function hideTip() {
      pop.hidden = true;
      activeBadge = null;
      pinnedByClick = false;
    }

    function showTip(badgeEl, pin) {
      var msg = badgeEl.getAttribute("data-lab-tip");
      if (!msg) return;
      pop.textContent = msg;
      pop.hidden = false;
      activeBadge = badgeEl;
      if (pin) pinnedByClick = true;

      var rect = badgeEl.getBoundingClientRect();
      var popRect = pop.getBoundingClientRect();
      var top = rect.bottom + 8;
      if (top + popRect.height > window.innerHeight - 10) {
        top = Math.max(10, rect.top - popRect.height - 8);
      }
      var leftPos = rect.left + rect.width / 2 - popRect.width / 2;
      leftPos = Math.max(10, Math.min(leftPos, window.innerWidth - popRect.width - 10));
      pop.style.top = Math.round(top) + "px";
      pop.style.left = Math.round(leftPos) + "px";
    }

    (cfg.tips || []).forEach(function (tip) {
      if (!tip || !tip.selector || !tip.text) return;
      var target = null;
      try {
        target = document.querySelector(tip.selector);
      } catch (e) {
        return;
      }
      if (!target) return;

      var tipBtn = document.createElement("button");
      tipBtn.type = "button";
      tipBtn.className = "lab-tip-badge";
      tipBtn.textContent = "?";
      tipBtn.setAttribute("aria-label", tip.text);
      tipBtn.setAttribute("data-lab-tip", tip.text);

      tipBtn.addEventListener("mouseenter", function () {
        if (!pinnedByClick) showTip(tipBtn, false);
      });
      tipBtn.addEventListener("mouseleave", function () {
        if (!pinnedByClick) hideTip();
      });
      tipBtn.addEventListener("focus", function () {
        if (!pinnedByClick) showTip(tipBtn, false);
      });
      tipBtn.addEventListener("blur", function () {
        if (!pinnedByClick) hideTip();
      });
      tipBtn.addEventListener("click", function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        if (activeBadge === tipBtn && pinnedByClick && !pop.hidden) {
          hideTip();
        } else {
          showTip(tipBtn, true);
        }
      });

      var tag = target.tagName ? target.tagName.toLowerCase() : "";
      if (tag === "button" || tag === "input" || tag === "select" || tag === "textarea") {
        target.insertAdjacentElement("afterend", tipBtn);
      } else {
        target.appendChild(tipBtn);
      }
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        hideTip();
        if (!isHidden) setGuideHidden(true);
      }
    });
    document.addEventListener("click", function (ev) {
      if (activeBadge && !ev.target.closest(".lab-tip-badge")) {
        hideTip();
      }
      if (!isHidden && !ev.target.closest(".lab-guide") && !ev.target.closest(".lab-topbar-btn")) {
        setGuideHidden(true);
      }
    });
    window.addEventListener("scroll", hideTip, { passive: true });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initLabGuide);
  } else {
    initLabGuide();
  }
})();
