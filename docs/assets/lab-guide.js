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

    // Closed by default: on-demand drawer never pushes content down
    var isHidden = true;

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
      hubTitle.textContent = "TDL // INDEX";
      left.appendChild(hubTitle);
    }

    var sep = document.createElement("span");
    sep.className = "lab-topbar-sep";
    sep.setAttribute("aria-hidden", "true");
    left.appendChild(sep);

    if (cfg.badge) {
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

    var toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "lab-topbar-btn";
    toggleBtn.textContent = "? GUIDE";
    toggleBtn.setAttribute("aria-expanded", "false");

    topbar.appendChild(left);
    topbar.appendChild(toggleBtn);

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
    heading.textContent = "OPERATOR GUIDE // 3 STEPS";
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
    foot.textContent = "TIP: Hover or click any [?] badge on controls for inline technical notes.";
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

    // Attach ? badges to target controls/metrics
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
