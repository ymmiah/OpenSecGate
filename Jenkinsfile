// Configure this job from a trusted, reviewed OpenSecGate revision.
// Never run a Jenkinsfile supplied by the target repository.
pipeline {
    agent { label 'opensecgate-trusted' }
    options {
        skipDefaultCheckout()
        disableConcurrentBuilds()
        timeout(time: 30, unit: 'MINUTES')
    }
    parameters {
        choice(name: 'OSG_MODE', choices: ['evaluate', 'scan'], description: 'Saved replay or authorised local static scan')
        string(name: 'OSG_CONTEXT', defaultValue: '', description: 'Trusted explicit local context JSON (optional)')
        string(name: 'OSG_CONTEXT_CACHE', defaultValue: '', description: 'Trusted offline KEV/EPSS cache (optional)')
        string(name: 'OSG_AS_OF', defaultValue: '', description: 'Scan-only UTC evidence date YYYY-MM-DD (optional)')
        string(name: 'OSG_TIMEOUT', defaultValue: '120', description: 'Per-scanner timeout, 1–300 seconds')
        string(name: 'OSG_BUNDLE', defaultValue: '', description: 'Local saved-report manifest (evaluate)')
        string(name: 'OSG_PROJECT', defaultValue: '', description: 'Separate local authorised checkout (scan)')
        string(name: 'OSG_SEMGREP_RULES', defaultValue: '', description: 'Trusted local rules outside the target')
        string(name: 'OSG_GITLEAKS_CONFIG', defaultValue: '', description: 'Trusted local config outside the target')
        booleanParam(name: 'OSG_ALLOW_OSV_NETWORK', defaultValue: false, description: 'Opt in to package identifiers sent to OSV (authorised scan only)')
        booleanParam(name: 'OSG_SCAN_ALLOWED', defaultValue: false, description: 'Confirm explicit authorisation for local scan')
    }
    stages {
        stage('Trusted OpenSecGate checkout') {
            steps {
                checkout scm
            }
        }
        stage('Verified security gate') {
            steps {
                script {
                    // Arguments come from environment data, never Groovy/shell interpolation.
                    withEnv([
                        "OSG_MODE=${params.OSG_MODE}",
                        "OSG_CONTEXT=${params.OSG_CONTEXT}",
                        "OSG_CONTEXT_CACHE=${params.OSG_CONTEXT_CACHE}",
                        "OSG_AS_OF=${params.OSG_AS_OF}",
                        "OSG_TIMEOUT=${params.OSG_TIMEOUT}",
                        "OSG_BUNDLE=${params.OSG_BUNDLE}",
                        "OSG_PROJECT=${params.OSG_PROJECT}",
                        "OSG_SEMGREP_RULES=${params.OSG_SEMGREP_RULES}",
                        "OSG_GITLEAKS_CONFIG=${params.OSG_GITLEAKS_CONFIG}",
                        "OSG_AUTHORISED=${params.OSG_SCAN_ALLOWED ? 'true' : 'false'}",
                        "OSG_ALLOW_OSV_NETWORK=${params.OSG_ALLOW_OSV_NETWORK ? 'true' : 'false'}"
                    ]) {
                        int status = sh(returnStatus: true, script: 'python3 -I scripts/jenkins_gate.py')
                        if (status == 1) {
                            unstable('OpenSecGate WARN (review required)')
                        } else if (status == 2) {
                            error('OpenSecGate policy BLOCK')
                        } else if (status != 0) {
                            error('OpenSecGate operational failure')
                        }
                    }
                }
            }
        }
    }
}
