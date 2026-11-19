import { useEffect, useState } from "react";
import logo from "./assets/logo.svg";
import schemaConteneurs from "./assets/schema-conteneurs.jpg";
import schemaScanner from "./assets/schema-scanner.jpg";
import "./landing.css";

/* ===== A REMPLIR : vos informations (affichées dans le pied de page) ===== */
export const SITE = {
  auteur: "Bray",
  email: "nantenainabryan95@gmail.com",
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
          <p>{SITE.auteur}</p>
          <p><a href={`mailto:${SITE.email}`}>{SITE.email}</a></p>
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
