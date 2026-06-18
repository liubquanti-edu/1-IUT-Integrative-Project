const progress = document.querySelector(".scroll-progress");
const reveals = document.querySelectorAll(".reveal");
const navigationLinks = document.querySelectorAll(".site-header nav a");
const sections = [...document.querySelectorAll("main section[id]")];

const revealObserver = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
        if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            revealObserver.unobserve(entry.target);
        }
    });
}, { threshold: 0.12 });

reveals.forEach((element) => revealObserver.observe(element));

function updatePageState() {
    const maximumScroll = document.documentElement.scrollHeight - window.innerHeight;
    const percentage = maximumScroll > 0 ? (window.scrollY / maximumScroll) * 100 : 0;
    progress.style.width = `${percentage}%`;

    const currentSection = sections
        .filter((section) => section.getBoundingClientRect().top <= 180)
        .at(-1);

    navigationLinks.forEach((link) => {
        link.classList.toggle("active", link.getAttribute("href") === `#${currentSection?.id}`);
    });
}

window.addEventListener("scroll", updatePageState, { passive: true });
window.addEventListener("load", updatePageState);
updatePageState();
