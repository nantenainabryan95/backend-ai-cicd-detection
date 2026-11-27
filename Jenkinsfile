// =============================================================================
// Pipeline VulnScan : scan (Trivy, Semgrep, Gitleaks) -> scoring -> analyse IA
//                     -> Quality Gate
// Le projet VulnScan est identifié AUTOMATIQUEMENT à partir de l'URL du dépôt Git :
// le même Jenkinsfile sert pour tous les projets (aucun identifiant en dur).
// =============================================================================

// Partagée entre les stages
def scoredFindings = []

// ---- Fonctions utilitaires --------------------------------------------------

@NonCPS
def parseJson(String text) {
    return new groovy.json.JsonSlurperClassic().parseText(text)
}

// Choisit les findings à envoyer à l'IA : pas les "low", déjà triés par priorité, plafonnés
@NonCPS
def pickForAnalysis(List findings, int max) {
    return findings.findAll { it.severity != 'low' }.take(max)
}

// Appel API : on récupère le code HTTP ET le corps de la réponse. En cas d'erreur, le message
// du serveur est affiché dans le log (avec returnStdout seul, il serait avalé).
// Pas de --retry ici : relancer un POST de scan sur une erreur 500 referait tout le scan.
def api(String method, String path, String body = null) {
    def tmp = "${env.WORKSPACE_TMP}/api-response.tmp"
    def cmd = "curl -sS --max-time 900 -o '${tmp}' -w '%{http_code}' " +
              "-H @'${env.WORKSPACE_TMP}/auth-header' -X ${method} '${params.VULNSCAN_API}${path}'"
    if (body) {
        cmd += " -H 'Content-Type: application/json' -d '${body}'"
    }
    def code = sh(script: cmd, returnStdout: true).trim()
    def resp = fileExists(tmp) ? readFile(tmp).trim() : ''
    if (!code.startsWith('2')) {
        error("API ${method} ${path} -> HTTP ${code} : ${resp}")
    }
    return resp
}

// Rend comparables deux écritures de la même URL Git :
//   https://github.com/o/r.git  =  git@github.com:o/r.git  =  https://jeton@github.com/o/r
@NonCPS
String normRepo(String u) {
    def s = (u ?: '').trim().toLowerCase()
    s = s.replaceAll('^[a-z+]+://', '')
    s = s.replaceAll('^[^@/]+@', '')
    s = s.replace(':', '/')
    s = s.replaceAll('\\.git$', '').replaceAll('/+$', '')
    return s
}

// Retire un éventuel jeton ou mot de passe d'une URL avant de l'enregistrer dans VulnScan
@NonCPS
String cleanUrl(String u) {
    return (u ?: '').trim().replaceAll('//[^/@]+@', '//')
}

// Cherche, parmi les projets de VulnScan : d'abord par URL de dépôt, puis par nom
@NonCPS
def findProject(List projects, String key, String name) {
    for (p in projects) {
        if (normRepo(p.repository_url) == key) { return p }
    }
    for (p in projects) {
        if ((p.name ?: '').toString().toLowerCase() == name) { return p }
    }
    return null
}

// Nom lisible du projet, déduit de l'URL (ex. .../mon-depot.git -> mon-depot)
@NonCPS
String repoName(String u) {
    return cleanUrl(u).tokenize('/').last().replaceAll('\\.git$', '').replaceAll('[^A-Za-z0-9._-]', '-')
}

// Chemin du code à scanner, tel que vu par la machine qui exécute Docker.
// Ordre : paramètre du build ; sinon dossier "workspace" de l'hôte + nom du dossier de travail
// de CE job (déduit de VULNSCAN_TARGET_PATH, qui désigne le workspace d'un job de la même
// installation Jenkins) ; sinon dossier de travail du build.
// Ainsi chaque projet scanne son propre code, et non celui du premier job configuré.
def targetPath() {
    def p = (params.TARGET_PATH ?: '').trim()
    if (p) { return p }
    def legacy = (env.VULNSCAN_TARGET_PATH ?: '').trim()
    if (legacy) {
        def root = legacy.replaceAll('/+$', '').replaceAll('/[^/]+$', '')
        return root + '/' + env.WORKSPACE.tokenize('/').last()
    }
    return env.WORKSPACE
}

def scanBody() {
    return """{"target_path":"${targetPath()}","jenkins_build_number":${env.BUILD_NUMBER},"git_commit_sha":"${env.GIT_SHA}"}"""
}

// ---- Notification Telegram --------------------------------------------------
// Envoie un message au développeur à la fin du build. Un échec d'envoi (réseau, jeton absent)
// est signalé dans la console mais ne change JAMAIS le résultat du build.
// Le texte passe par un fichier : aucun problème de guillemets ni d'accents.
def notifyTelegram(String text) {
    if (!params.NOTIFY_TELEGRAM) { return }
    try {
        withCredentials([string(credentialsId: 'telegram-bot-token', variable: 'TG_TOKEN'),
                         string(credentialsId: 'telegram-chat-id',   variable: 'TG_CHAT')]) {
            writeFile file: "${env.WORKSPACE_TMP}/tg-message.txt", text: text, encoding: 'UTF-8'
            sh '''curl -sS --fail-with-body --max-time 15 -o /dev/null "https://api.telegram.org/bot${TG_TOKEN}/sendMessage" --data-urlencode "chat_id=${TG_CHAT}" --data-urlencode "text@${WORKSPACE_TMP}/tg-message.txt"'''
        }
        echo 'Notification Telegram envoyée.'
    } catch (err) {
        echo "Notification Telegram non envoyée : ${err.message}"
    }
}

def buildMessage(String icon, String title) {
    def gate = env.GATE_MESSAGE ?: 'non évalué (le pipeline s\'est arrêté avant)'
    def sha  = (env.GIT_SHA ?: 'inconnu').take(7)
    return "${icon} VulnScan : ${title}\nProjet : ${env.JOB_NAME}\nBuild : #${env.BUILD_NUMBER} | Commit : ${sha}\nQuality Gate : ${gate}\nDétails : ${env.BUILD_URL}"
}

// ---- Pipeline ---------------------------------------------------------------

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    triggers {
        // Interroge le dépôt Git toutes les 5 minutes environ ; un nouveau commit lance le build.
        pollSCM('H/5 * * * *')
    }

    parameters {
        string(name: 'VULNSCAN_API',     defaultValue: 'http://host.docker.internal:8000',
               description: "URL de l'API VulnScan, vue depuis Jenkins")
        string(name: 'PROJECT_ID',       defaultValue: '',
               description: "Id du projet dans VulnScan. VIDE = identifié automatiquement par l'URL du dépôt Git (créé s'il n'existe pas)")
        string(name: 'REPO_URL',         defaultValue: '',
               description: "Seulement pour un job 'Pipeline script' sans dépôt Git associé : URL du dépôt à cloner")
        string(name: 'TARGET_PATH',      defaultValue: '',
               description: "Chemin du code à scanner TEL QUE VU PAR L'HÔTE DOCKER (avec des /). Vide = variable VULNSCAN_TARGET_PATH de Jenkins, sinon dossier de travail du build")
        string(name: 'MAX_AI_ANALYSES', defaultValue: '10',
               description: "Nb max de findings analysés par l'IA (les plus prioritaires)")
        string(name: 'MAX_CRITICAL',    defaultValue: '',
               description: "Quality Gate : nb max de critiques. Vide = seuil réglé dans VulnScan (page Projets)")
        string(name: 'MAX_HIGH',        defaultValue: '',
               description: "Quality Gate : nb max de hauts. Vide = seuil réglé dans VulnScan (page Projets)")
        booleanParam(name: 'NOTIFY_TELEGRAM', defaultValue: true,
                     description: "Envoyer un message Telegram à la fin du build (identifiants telegram-bot-token et telegram-chat-id dans Jenkins)")
    }

    stages {

        stage('Checkout') {
            steps {
                script {
                    if (params.REPO_URL?.trim()) {
                        // Job "Pipeline script" (script collé dans Jenkins) : clonage direct
                        git branch: 'master', url: params.REPO_URL.trim()
                    } else {
                        // Job "Pipeline script from SCM" ou Multibranch / Organisation GitHub
                        checkout scm
                    }
                    env.GIT_SHA = sh(script: 'git rev-parse HEAD', returnStdout: true).trim()
                    // Supprime les fichiers non versionnés des builds précédents (rapports, JSON...)
                    sh 'git clean -ffdx'
                    sh 'git status --short'
                    echo "Dossier scanné = code du commit ${env.GIT_SHA}"
                }
                echo "Build Jenkins : #${env.BUILD_NUMBER} | Commit : ${env.GIT_SHA}"
            }
        }

        stage('Tests unitaires (API)') {
            // Exécuté seulement si le dépôt contient des tests (ce qui est le cas de VulnScan).
            when { expression { fileExists('tests') && fileExists('requirements-dev.txt') } }
            steps {
                script {
                    def hasDocker = sh(script: 'command -v docker >/dev/null 2>&1', returnStatus: true) == 0
                    if (hasDocker) {
                        // Les tests tournent dans un conteneur Python propre, sur une base SQLite en mémoire :
                        // aucun serveur ni PostgreSQL n'est nécessaire. Rien n'est écrit dans le dossier du projet.
                        sh """docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v '${targetPath()}:/app' -v pip-cache:/root/.cache/pip -w /app python:3.12-slim sh -c "pip install -q --retries 5 --timeout 60 -r requirements.txt -r requirements-dev.txt && python -m pytest -v -p no:cacheprovider" """
                    } else {
                        unstable('Docker est introuvable dans Jenkins : les tests unitaires n\'ont pas été exécutés.')
                    }
                }
            }
        }

        stage('API VulnScan disponible ?') {
            steps {
                sh "curl -sS --fail-with-body --max-time 10 --retry 3 --retry-connrefused ${params.VULNSCAN_API}/health"
            }
        }

        stage('Connexion API') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'vulnscan-api',
                                                  usernameVariable: 'API_USER',
                                                  passwordVariable: 'API_PASS')]) {
                    script {
                        def raw = sh(
                            script: '''curl -sS --fail-with-body --max-time 30 -X POST "$VULNSCAN_API/auth/login" --data-urlencode "username=$API_USER" --data-urlencode "password=$API_PASS"''',
                            returnStdout: true
                        ).trim()
                        def token = parseJson(raw).access_token
                        // Fichier d'en-tête : le jeton n'est jamais écrit dans les logs
                        writeFile file: "${env.WORKSPACE_TMP}/auth-header", text: "Authorization: Bearer ${token}\n"
                        echo 'Connecté à l\'API VulnScan (compte de service).'
                    }
                }
            }
        }

        stage('Identification du projet') {
            steps {
                script {
                    def wanted = (params.PROJECT_ID ?: '').trim()
                    if (wanted) {
                        env.RESOLVED_PROJECT_ID = wanted
                        echo "Projet VulnScan imposé par le paramètre : #${wanted}"
                    } else {
                        def repoUrl = sh(script: 'git config --get remote.origin.url', returnStdout: true).trim()
                        def found = findProject(parseJson(api('GET', '/projects')), normRepo(repoUrl), repoName(repoUrl).toLowerCase())
                        if (found) {
                            env.RESOLVED_PROJECT_ID = "${found.id}"
                            echo "Projet reconnu par son dépôt : #${found.id} (${found.name})"
                        } else {
                            // Dépôt inconnu : le projet est créé automatiquement dans VulnScan
                            def body = """{"name":"${repoName(repoUrl)}","repository_url":"${cleanUrl(repoUrl)}"}"""
                            def created = parseJson(api('POST', '/projects', body))
                            env.RESOLVED_PROJECT_ID = "${created.id}"
                            echo "Nouveau projet créé dans VulnScan : #${created.id} (${created.name})"
                        }
                    }
                }
            }
        }

        stage('Scan Trivy (dépendances)') {
            steps {
                script { api('POST', "/projects/${env.RESOLVED_PROJECT_ID}/scan/trivy", scanBody()) }
            }
        }

        stage('Scan Semgrep (code)') {
            steps {
                script { api('POST', "/projects/${env.RESOLVED_PROJECT_ID}/scan/semgrep", scanBody()) }
            }
        }

        stage('Scan Gitleaks (secrets)') {
            steps {
                script { api('POST', "/projects/${env.RESOLVED_PROJECT_ID}/scan/gitleaks", scanBody()) }
            }
        }

        stage('Calcul des scores') {
            steps {
                script {
                    // ?build=N : seulement les findings vus à CE build. Réponse déjà triée par priorité.
                    def raw = api('POST', "/projects/${env.RESOLVED_PROJECT_ID}/score?build=${env.BUILD_NUMBER}")
                    writeFile file: 'vulnscan-findings.json', text: raw
                    scoredFindings = parseJson(raw)
                    echo "${scoredFindings.size()} finding(s) pour ce build."
                }
            }
        }

        stage('Analyse IA') {
            steps {
                script {
                    def toAnalyze = pickForAnalysis(scoredFindings, params.MAX_AI_ANALYSES.toInteger())

                    if (toAnalyze.isEmpty()) {
                        echo 'Aucune vulnérabilité à analyser.'
                    }
                    for (int i = 0; i < toAnalyze.size(); i++) {
                        def f = toAnalyze[i]

                        // Déjà analysé lors d'un build précédent : on économise le quota Groq
                        def deja = parseJson(api('GET', "/findings/${f.id}/analyses"))
                        if (deja.size() > 0) {
                            echo "Finding #${f.id} déjà analysé, ignoré."
                            continue
                        }

                        // Une erreur du LLM (quota 429, timeout) ne doit pas faire tomber le pipeline
                        catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                            echo "Analyse IA #${f.id} [${f.severity}] ${f.title}"
                            api('POST', "/findings/${f.id}/analyze")
                        }
                        sleep time: 3, unit: 'SECONDS'
                    }
                }
            }
        }

        stage('Quality Gate') {
            steps {
                script {
                    // Seuils : ceux du projet dans VulnScan, sauf si un paramètre du job en impose.
                    def gateQuery = "build=${env.BUILD_NUMBER}&record=true"
                    if (params.MAX_CRITICAL?.trim()) { gateQuery += "&max_critical=${params.MAX_CRITICAL.trim()}" }
                    if (params.MAX_HIGH?.trim())     { gateQuery += "&max_high=${params.MAX_HIGH.trim()}" }
                    def url = "${params.VULNSCAN_API}/projects/${env.RESOLVED_PROJECT_ID}/quality-gate?${gateQuery}"

                    // On lit le code HTTP nous-mêmes : 200 = passé, 422 = bloqué, autre = erreur technique
                    def code = sh(
                        script: "curl -sS --max-time 60 -H @'${env.WORKSPACE_TMP}/auth-header' -o gate.json -w '%{http_code}' '${url}'",
                        returnStdout: true
                    ).trim()
                    def body = readFile('gate.json')
                    archiveArtifacts artifacts: 'gate.json', allowEmptyArchive: true

                    def data = parseJson(body)
                    if (code == '200') {
                        echo data.message
                        env.GATE_MESSAGE = data.message
                    } else if (code == '422' && data.detail instanceof Map && data.detail.passed == false) {
                        echo data.detail.message
                        echo "Findings bloquants : ${data.detail.finding_ids}"
                        env.GATE_MESSAGE = "${data.detail.message} Findings bloquants : ${data.detail.finding_ids}"
                        error("Quality Gate ÉCHOUÉ : ${data.detail.message}")
                    } else {
                        error("Erreur technique sur le Quality Gate (HTTP ${code}) : ${body}")
                    }
                }
            }
        }
    }

    post {
        always {
            sh "rm -f '${env.WORKSPACE_TMP}/auth-header' '${env.WORKSPACE_TMP}/api-response.tmp'"
            archiveArtifacts artifacts: 'vulnscan-findings.json', allowEmptyArchive: true
            echo "Build Jenkins terminé : #${env.BUILD_NUMBER}"
        }
        success  {
            echo 'PIPELINE VULNSCAN : SUCCÈS - Quality Gate passé'
            script { notifyTelegram(buildMessage('✅', 'livraison autorisée')) }
        }
        unstable {
            echo 'PIPELINE VULNSCAN : INSTABLE - un stage est en jaune (tests non exécutés ou analyse IA échouée), voir les logs'
            script { notifyTelegram(buildMessage('⚠️', 'build instable')) }
        }
        failure  {
            echo 'PIPELINE VULNSCAN : ÉCHEC - voir le stage en rouge (Quality Gate ou erreur technique)'
            script { notifyTelegram(buildMessage('❌', 'livraison bloquée ou erreur technique')) }
        }
    }
}
