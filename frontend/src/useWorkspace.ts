import { useCallback, useEffect, useMemo, useState } from "react";

import { api, errorMessage } from "./api";
import { latestBuildOf } from "./ui";
import type {
  AnalysisDetail,
  BuildRun,
  Finding,
  NewUser,
  DecisionKind,
  GateSettings,
  UserUpdate,
  Project,
  QualityGateResult,
  User,
} from "./types";

/**
 * Seuils du Quality Gate affichés dans l'interface.
 * À garder identiques aux paramètres du Jenkinsfile (MAX_CRITICAL / MAX_HIGH).
 */
const PROJECT_KEY = "vulnscan_project";

/**
 * Toutes les données de l'application, chargées une seule fois et partagées
 * par les pages (tableau de bord, findings, analyses...).
 */
export function useWorkspace() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState<number | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [analyses, setAnalyses] = useState<AnalysisDetail[]>([]);
  const [builds, setBuilds] = useState<BuildRun[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [gate, setGate] = useState<QualityGateResult | null>(null);
  const [gateSettings, setGateSettings] = useState<GateSettings | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  /** Recharge findings, analyses, builds et Quality Gate d'un projet. */
  const refresh = useCallback(async (id: number) => {
    setLoading(true);
    setError(null);

    try {
      const [f, a, b, s] = await Promise.all([
        api.listFindings(id),
        api.listProjectAnalyses(id),
        api.listBuilds(id),
        api.getGateSettings(id).catch(() => null),
      ]);

      f.sort((x, y) => (y.priority_score ?? 0) - (x.priority_score ?? 0));
      setFindings(f);
      setAnalyses(a);
      setBuilds(b);
      setGateSettings(s);

      const latest = latestBuildOf(f, b);
      try {
        setGate(
          await api.getQualityGate(id, {
            build: latest ?? undefined,
          })
        );
      } catch (e) {
        setGate(null);
        setError(errorMessage(e));
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  const selectProject = useCallback(
    (id: number) => {
      setProjectId(id);
      setFindings([]);
      setAnalyses([]);
      setBuilds([]);
      setGate(null);
      setGateSettings(null);
      try {
        localStorage.setItem(PROJECT_KEY, String(id));
      } catch {
        // stockage indisponible : la sélection ne sera pas mémorisée
      }
      return refresh(id);
    },
    [refresh]
  );

  const loadUsers = useCallback(async () => {
    try {
      setUsers(await api.listUsers());
    } catch {
      // non bloquant : on affichera l'identifiant à la place du nom
    }
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const list = await api.listProjects();
        setProjects(list);

        let saved = NaN;
        try {
          saved = Number(localStorage.getItem(PROJECT_KEY));
        } catch {
          // ignoré
        }

        const first = list.find((p) => p.id === saved) ?? list[0];
        if (first) await selectProject(first.id);
      } catch (e) {
        setError(errorMessage(e));
      }
    })();
    loadUsers();
  }, [selectProject, loadUsers]);

  /* ---------------- DONNÉES CALCULÉES ---------------- */

  const latestBuild = useMemo(() => latestBuildOf(findings, builds), [findings, builds]);

  const latestCommit = useMemo(
    () =>
      latestBuild === null
        ? null
        : builds.find((b) => b.build_number === latestBuild)?.git_commit_sha ??
          findings.find((f) => f.jenkins_build_number === latestBuild)?.git_commit_sha ?? null,
    [findings, builds, latestBuild]
  );

  /** Dernière analyse de chaque finding (la liste arrive de la plus récente à la plus ancienne). */
  const latestAnalysis = useMemo(() => {
    const map: Record<number, AnalysisDetail> = {};
    analyses.forEach((a) => {
      if (!(a.finding_id in map)) map[a.finding_id] = a;
    });
    return map;
  }, [analyses]);

  const pendingCount = useMemo(
    () => Object.values(latestAnalysis).filter((a) => a.human_status === "en_attente").length,
    [latestAnalysis]
  );

  const userNames = useMemo(() => {
    const names: Record<number, string> = {};
    users.forEach((u) => {
      names[u.id] = u.username;
    });
    return names;
  }, [users]);

  const project = projects.find((p) => p.id === projectId) ?? null;

  /* ---------------- ACTIONS ---------------- */

  async function run(action: () => Promise<unknown>) {
    setError(null);
    try {
      await action();
      if (projectId !== null) await refresh(projectId);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  /** Lève une erreur en cas d'échec : le formulaire l'affiche lui-même. */
  async function createProject(name: string, repositoryUrl: string) {
    const created = await api.createProject(name, repositoryUrl);
    setProjects((prev) => [...prev, created]);
    await selectProject(created.id);
    return created;
  }

  /** Supprime un projet ; si c'était le projet ouvert, ouvre un autre projet. */
  async function deleteProject(id: number) {
    await api.deleteProject(id);
    const restants = projects.filter((p) => p.id !== id);
    setProjects(restants);
    if (id === projectId && restants[0]) await selectProject(restants[0].id);
  }

  const runScan = (scanner: "trivy" | "semgrep" | "gitleaks", path: string) =>
    run(() => {
      if (projectId === null) return Promise.resolve();
      if (scanner === "trivy") return api.scanTrivy(projectId, path);
      if (scanner === "semgrep") return api.scanSemgrep(projectId, path);
      return api.scanGitleaks(projectId, path);
    });

  const runScoring = () =>
    run(() => (projectId === null ? Promise.resolve() : api.scoreProject(projectId)));

  const analyze = (findingId: number) => run(() => api.analyzeFinding(findingId));

  /** La décision humaine peut débloquer (ou rebloquer) le Quality Gate : on recharge tout. */
  const review = (analysisId: number, status: "approuve" | "rejete") =>
    run(() => api.reviewAnalysis(analysisId, { human_status: status }));

  /** Lève une erreur en cas d'échec (affichée dans le formulaire par la page). */
  async function createUser(user: NewUser) {
    await api.createUser(user);
    await loadUsers();
  }

  async function updateUser(id: number, data: UserUpdate) {
    await api.updateUser(id, data);
    await loadUsers();
  }

  async function deleteUser(id: number) {
    await api.deleteUser(id);
    await loadUsers();
  }

  /** Lève une erreur en cas d'échec ; recharge tout, car la décision peut débloquer le Quality Gate. */
  async function decideFinding(findingId: number, decision: DecisionKind, reason: string) {
    await api.decideFinding(findingId, { decision, reason });
    if (projectId !== null) await refresh(projectId);
  }

  async function saveGateSettings(maxCritical: number, maxHigh: number) {
    if (projectId === null) return;
    await api.saveGateSettings(projectId, { max_critical: maxCritical, max_high: maxHigh });
    await refresh(projectId);
  }

  return {
    projects,
    project,
    projectId,
    findings,
    analyses,
    builds,
    users,
    gate,
    loading,
    error,
    setError,
    latestBuild,
    latestCommit,
    latestAnalysis,
    pendingCount,
    userNames,
    selectProject,
    createProject,
    deleteProject,
    runScan,
    runScoring,
    analyze,
    review,
    createUser,
    updateUser,
    deleteUser,
    gateSettings,
    decideFinding,
    saveGateSettings,
  };
}

export type Workspace = ReturnType<typeof useWorkspace>;
