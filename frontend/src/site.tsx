import { useEffect, useState } from "react";
import logo from "./assets/logo.svg";
import schemaConteneurs from "./assets/schema-conteneurs.jpg";
import schemaScanner from "./assets/schema-scanner.jpg";
import "./landing.css";

/* ===== A REMPLIR : vos informations (affichées dans le pied de page) ===== */
export const SITE = {
  auteur: "Prénom NOM",
  email: "nantenainabryan95@gmail.com",
  whatsapp: "+261344833081",
  whatsappAffiche: "+261 34 48 330 81",
  annee: "2026",
};

export function Logo({ taille = 40 }: { taille?: number }) {
  return (
    <a className="lp-brand" href="#/">
      <img src={logo} alt="" width={taille} height={taille} />
      <span>VulnScan</span>
    </a>
  );
}

function IconMail() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z" />
      <polyline points="22,6 12,13 2,6" />
    </svg>
  );
}

function IconWhatsApp() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z" />
      <path d="M9.5 8.5c.3 2 2.5 4.2 5 5l1.2-1.2-1.8-1-.9.7c-.7-.3-1.6-1.2-1.9-1.9l.7-.9-1-1.8z" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function SiteFooter() {
  return (
    <footer className="lp-site-footer">
      <div className="lp-footer-grid">
        <div>
          <Logo taille={32} />
          <p>Détection automatisée des vulnérabilités dans une chaîne CI/CD par intelligence artificielle.</p>
        </div>
        <div>
          <h4>Contact</h4>
          <p className="lp-contact">
            <span className="lp-contact-ico lp-wa"><IconWhatsApp /></span>
            <a href={`https://wa.me/${SITE.whatsapp.replace("+", "")}`} target="_blank" rel="noreferrer">
              {SITE.whatsappAffiche}
            </a>
          </p>
          <p className="lp-contact">
            <span className="lp-contact-ico lp-mail"><IconMail /></span>
            <a href={`mailto:${SITE.email}`}>{SITE.email}</a>
          </p>
        </div>
      </div>
      <div className="lp-footer-bottom">© {SITE.annee} VulnScan · {SITE.auteur}. Tous droits réservés.</div>
    </footer>
  );
}

const SLIDES = [
  { img: schemaConteneurs, titre: "Sécurité de bout en bout", texte: "Chaque livraison est contrôlée avant d'atteindre la production." },
  { img: schemaScanner, titre: "Scanner de vulnérabilités CI/CD", texte: "Dépendances, code source et secrets analysés à chaque build.", bandeau: true },
];

/** Boîte animée : les schémas défilent en fondu avec un léger zoom. */
export function SchemaCarousel() {
  const [i, setI] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setI((v) => (v + 1) % SLIDES.length), 5500);
    return () => clearInterval(t);
  }, []);
  return (
    <div className="lp-carousel">
      <div className="lp-carousel-frame">
        {SLIDES.map((s, k) => (
          <div key={k} className={"lp-slide" + (k === i ? " on" : "")} aria-hidden={k !== i}>
            <div className="lp-slide-inner">
              <img src={s.img} alt={s.titre} />
              {s.bandeau && <div className="lp-slide-banner">SCANNER DE VULNÉRABILITÉS CI/CD</div>}
            </div>
          </div>
        ))}
        <div className="lp-scanline" />
      </div>
      <div className="lp-carousel-cap">
        <strong>{SLIDES[i].titre}</strong>
        <span>{SLIDES[i].texte}</span>
      </div>
      <div className="lp-dots">
        {SLIDES.map((_, k) => (
          <button key={k} className={k === i ? "on" : ""} onClick={() => setI(k)} aria-label={`Schéma ${k + 1}`} />
        ))}
      </div>
    </div>
  );
}