/* Small progressive enhancements for the OpenStor website. */
(function () {
  "use strict";

  const copyButton = document.querySelector(".os-copy");
  if (copyButton && navigator.clipboard) {
    copyButton.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(copyButton.dataset.copy || "");
        const label = copyButton.textContent;
        copyButton.textContent = "Copied";
        window.setTimeout(() => { copyButton.textContent = label; }, 1600);
      } catch (_) {
        copyButton.textContent = "Copy failed";
      }
    });
  }

  const cards = document.querySelectorAll(".os-card, .os-project");
  if ("IntersectionObserver" in window && cards.length) {
    cards.forEach((card) => {
      card.style.opacity = "0";
      card.style.transform = "translateY(10px)";
    });
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.style.transition = "opacity .45s ease, transform .45s ease";
          entry.target.style.opacity = "1";
          entry.target.style.transform = "none";
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08 });
    cards.forEach((card) => observer.observe(card));
  }
})();
