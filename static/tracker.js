/*
 * Sentinel behaviour tracker.
 * Collects typing rhythm, mouse activity and basic device signals,
 * and exposes them as window.SentinelTracker.getBehaviour().
 */
(function () {
  "use strict";

  var keyTimes = [];
  var mouseMoves = 0;
  var firstMove = null;
  var lastMove = null;

  document.addEventListener("keydown", function () {
    keyTimes.push(Date.now());
    if (keyTimes.length > 500) {
      keyTimes.shift();
    }
  });

  document.addEventListener("mousemove", function () {
    var now = Date.now();
    if (firstMove === null) {
      firstMove = now;
    }
    lastMove = now;
    mouseMoves = Math.min(mouseMoves + 1, 100000);
  });

  // Average gap (ms) between consecutive key presses.
  // Gaps over 2 seconds are pauses, not typing, so they are ignored.
  function typingSpeed() {
    var total = 0;
    var count = 0;
    for (var i = 1; i < keyTimes.length; i++) {
      var gap = keyTimes[i] - keyTimes[i - 1];
      if (gap > 0 && gap < 2000) {
        total += gap;
        count++;
      }
    }
    return count === 0 ? 0 : total / count;
  }

  // Mouse-move events per second while the mouse was actually moving.
  function mouseSpeed() {
    if (mouseMoves === 0 || firstMove === null) {
      return 0;
    }
    var seconds = Math.max((lastMove - firstMove) / 1000, 1);
    return Math.min(mouseMoves / seconds, 5000);
  }

  function timezone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      return "";
    }
  }

  window.SentinelTracker = {
    getBehaviour: function () {
      return {
        typing_speed: typingSpeed(),
        mouse_speed: mouseSpeed(),
        login_hour: new Date().getHours(),
        userAgent: navigator.userAgent || "",
        screen: screen.width + "x" + screen.height,
        timezone: timezone(),
        language: navigator.language || "",
        platform: navigator.platform || ""
      };
    }
  };
})();