"use strict";
const toggle=document.querySelector(".menu-toggle"),links=document.querySelector(".nav-links");
toggle.addEventListener("click",()=>{const opened=links.classList.toggle("open");toggle.setAttribute("aria-expanded",String(opened));});
document.querySelectorAll(".nav-links a").forEach(link=>link.addEventListener("click",()=>{links.classList.remove("open");toggle.setAttribute("aria-expanded","false");}));
document.querySelectorAll(".copy").forEach(button=>button.addEventListener("click",async()=>{const contents=button.parentElement.querySelector("code").textContent;const previous=button.textContent;try{await navigator.clipboard.writeText(contents);button.textContent="Copied!";}catch{button.textContent="Select text";}setTimeout(()=>button.textContent=previous,2000);}));
const dialog=document.getElementById("lightbox");const preview=dialog.querySelector("img");const caption=dialog.querySelector("p");
document.querySelectorAll(".shot").forEach(button=>button.addEventListener("click",()=>{const image=button.querySelector("img");preview.src=image.src;preview.alt=image.alt;caption.textContent=button.dataset.caption;dialog.showModal();}));
dialog.querySelector(".close-lightbox").addEventListener("click",()=>dialog.close());
dialog.addEventListener("click",event=>{if(event.target===dialog)dialog.close();});
