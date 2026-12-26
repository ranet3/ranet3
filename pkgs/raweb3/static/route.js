// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

const root = document.querySelector(".examples");
const button = root.querySelector(".playback");
const motion = matchMedia("(prefers-reduced-motion: reduce)");
function play(running) {
  root.classList.toggle("running", running);
  button.firstElementChild.textContent = running ? "Pause" : "Play";
}
root.querySelector('use[href="#srv6"]').addEventListener(
  "animationiteration",
  () => {
    root.dataset.link =
      { up: "loss", loss: "down", down: "up" }[root.dataset.link];
  },
);
button.onclick = () => play(!root.classList.contains("running"));
motion.onchange = () => play(!motion.matches);
root.dataset.link = "up";
button.hidden = false;
play(!motion.matches);
