import { Logo, SiteFooter, SITE } from "./site";
import { navigate } from "./router";
import hero from "./assets/hero-fond.jpg";
import schemaConteneurs from "./assets/schema-conteneurs.jpg";
import schemaScanner from "./assets/schema-scanner.jpg";

const PROBLEMES = [
  ["Trop d'alertes", "Chaque outil produit sa propre liste, dans son propre format, avec des doublons et des faux positifs."],
  ["Une priorisation limitée", "Le score de gravité seul ne dit rien de la probabilité d'exploitation ni du contexte du projet."],
  ["Une décision difficile", "Bloquer tout ralentit les équipes, tout tolérer expose l'application."],
];

const ETAPES = [
  ["1", "Déclenchement", "Une modification du code lance le pipeline Jenkins."],
  ["2", "Analyse", "Trois scanners examinent les dépendances, le code et les secrets."],
  ["3", "Priorisation", "Un score de 0 à 100 classe chaque vulnérabilité."],
  ["4", "Analyse par l'IA", "Un modèle de langage donne un verdict motivé et propose un correctif."],
  ["5", "Validation humaine", "Un analyste habilité confirme ou rejette le verdict."],
  ["6", "Quality Gate", "La livraison est autorisée ou bloquée selon des seuils réglables."],
];

const FONCTIONS = [
  ["Détection multi-outils", "Trois contrôles complémentaires : dépendances vulnérables, défauts du code source, secrets exposés."],
  ["Format commun", "Tous les résultats sont harmonisés et enregistrés dans une base de données unique."],
  ["Sans doublon", "Une vulnérabilité déjà connue n'est pas recréée d'un build à l'autre, et les décisions sont conservées."],
  ["Score de priorité", "Un calcul transparent à partir de la gravité, de la probabilité d'exploitation, des attaques connues et de l'exposition."],
  ["Assistant IA", "Verdict motivé (menace réelle, faux positif, incertain), priorité ajustée et correctif suggéré."],
  ["Contrôle humain", "L'IA conseille, l'analyste décide. Chaque décision est journalisée avec son auteur et sa justification."],
  ["Quality Gate", "Seuils paramétrables par projet, appliqués automatiquement à chaque livraison."],
  ["Traçabilité", "Chaque résultat est relié au projet, au build et à la modification du code qui l'ont révélé."],
];

const FACTEURS = [
  ["Gravité technique", "Le score CVSS de la faille, ramené sur 100."],
  ["Probabilité d'exploitation", "Le score EPSS : la faille sera-t-elle exploitée prochainement ?"],
  ["Attaques connues", "Le catalogue KEV de la CISA : une faille listée devient critique."],
  ["Exposition", "Un point supplémentaire lorsque le composant est accessible de l'extérieur."],
];

const ROLES = [
  ["Développeur", "Consulte les résultats, comprend l'origine d'une alerte et applique le correctif proposé."],
  ["Responsable sécurité", "Examine les alertes, confirme ou rejette les verdicts de l'IA, décide des faux positifs."],
  ["Responsable technique", "Suit l'état de sécurité du projet et règle les seuils du Quality Gate."],
  ["Administrateur", "Gère les comptes, les droits et les projets suivis."],
];

function Landing() {
  const aller = () => navigate("/login");
  return (
    <div className="landing">
      <header className="lp-topbar">
        <Logo />
        <nav>
          <a href="#probleme" onClick={(e) => voir(e, "probleme")}>Problème</a>
          <a href="#fonctionnement" onClick={(e) => voir(e, "fonctionnement")}>Fonctionnement</a>
          <a href="#fonctions" onClick={(e) => voir(e, "fonctions")}>Fonctions</a>
          <a href="#roles" onClick={(e) => voir(e, "roles")}>Rôles</a>
        </nav>
        <button className="btn btn-primary" onClick={aller}>Connexion</button>
      </header>

      <section className="lp-hero" style={{ backgroundImage: `linear-gradient(90deg, rgba(7,18,52,.92) 25%, rgba(7,18,52,.35)), url(${hero})` }}>
        <div className="lp-hero-text">
          <h1>Scanner de vulnérabilités pour chaîne CI/CD</h1>
          <p className="lp-lead">
            VulnScan détecte, priorise et analyse automatiquement les vulnérabilités à chaque livraison,
            avec l'appui de l'intelligence artificielle et sous le contrôle final d'un analyste.
          </p>
          <p className="lp-kicker">Analyse · Détecte · Protège</p>
          <div className="lp-hero-actions">
            <button className="btn btn-primary lp-lg" onClick={aller}>Connexion</button>
            <a className="btn lp-ghost lp-lg" href="#fonctionnement" onClick={(e) => voir(e, "fonctionnement")}>Découvrir le fonctionnement</a>
          </div>
        </div>
      </section>

      <section id="probleme" className="lp-block">
        <h2>Le problème</h2>
        <p className="lp-sub">Les contrôles de sécurité automatisés produisent beaucoup de résultats, mais peu de décisions.</p>
        <div className="lp-cards lp-c3">
          {PROBLEMES.map(([t, d]) => <article key={t}><h3>{t}</h3><p>{d}</p></article>)}
        </div>
      </section>

      <section id="fonctionnement" className="lp-block lp-dark">
        <h2>Comment ça fonctionne</h2>
        <p className="lp-sub">Six étapes, déclenchées automatiquement à chaque livraison.</p>
        <ol className="lp-flow">
          {ETAPES.map(([n, t, d]) => <li key={n}><span className="lp-num">{n}</span><h3>{t}</h3><p>{d}</p></li>)}
        </ol>
        <div className="lp-schemas">
          <figure>
            <img src={schemaConteneurs} alt="Sécurité des applications conteneurisées" />
            <figcaption>Sécurité des applications et des conteneurs</figcaption>
          </figure>
          <figure>
            <div className="lp-slide-inner"><img src={schemaScanner} alt="" /><div className="lp-slide-banner">SCANNER DE VULNÉRABILITÉS CI/CD</div></div>
            <figcaption>Analyse automatique à chaque build</figcaption>
          </figure>
        </div>
      </section>

      <section id="fonctions" className="lp-block">
        <h2>Fonctionnalités</h2>
        <div className="lp-cards lp-c4">
          {FONCTIONS.map(([t, d]) => <article key={t}><h3>{t}</h3><p>{d}</p></article>)}
        </div>
      </section>

      <section className="lp-block lp-dark">
        <h2>Un score fondé sur le risque réel</h2>
        <p className="lp-sub">Quatre facteurs se combinent pour classer chaque vulnérabilité de 0 à 100.</p>
        <div className="lp-cards lp-c4">
          {FACTEURS.map(([t, d]) => <article key={t}><h3>{t}</h3><p>{d}</p></article>)}
        </div>
      </section>

      <section id="roles" className="lp-block">
        <h2>Pour chaque profil</h2>
        <div className="lp-cards lp-c4">
          {ROLES.map(([t, d]) => <article key={t}><h3>{t}</h3><p>{d}</p></article>)}
        </div>
      </section>

      <section className="lp-cta">
        <h2>Prêt à sécuriser vos livraisons ?</h2>
        <p>Connectez-vous pour consulter vos projets, vos vulnérabilités et vos analyses.</p>
        <button className="btn btn-primary lp-lg" onClick={aller}>Connexion</button>
      </section>

      <SiteFooter />
    </div>
  );
}

/** Défilement vers une section sans casser la navigation par "hash". */
function voir(e: React.MouseEvent, id: string) {
  e.preventDefault();
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
}

export default Landing;
