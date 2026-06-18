const progress = document.querySelector(".progress");
const header = document.querySelector(".header");
const menu = document.querySelector(".menu-button");
const links = document.querySelector(".nav-links");

function updatePage() {
    const max = document.documentElement.scrollHeight - innerHeight;
    if (progress) progress.style.width = `${max > 0 ? scrollY / max * 100 : 0}%`;
    header?.classList.toggle("scrolled", scrollY > 20);
}

menu?.addEventListener("click", () => {
    const open = links.classList.toggle("open");
    menu.setAttribute("aria-expanded", open);
});

document.querySelectorAll(".nav-links a").forEach((link) => {
    link.addEventListener("click", () => links?.classList.remove("open"));
});

const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
        if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            observer.unobserve(entry.target);
        }
    });
}, { threshold: .1 });

document.querySelectorAll(".reveal").forEach((element) => observer.observe(element));
addEventListener("scroll", updatePage, { passive: true });
updatePage();
