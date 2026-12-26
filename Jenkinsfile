pipeline {
    agent any
    options { disableConcurrentBuilds(); timestamps() }
    stages {
        stage('Checkout') { steps { checkout scm } }
        stage('Test') {
            steps {
                sh 'docker build --target test -t ai-driven-siem-test .'
            }
        }
        stage('Build') { steps { sh 'docker build -t ai-driven-siem-ci .' } }
        stage('Container smoke test') {
            steps {
                sh '''
                    name="siem-smoke-$BUILD_NUMBER"
                    docker run -d --name "$name" ai-driven-siem-ci
                    trap 'docker logs "$name"; docker rm -f "$name"' EXIT
                    for i in $(seq 1 30); do
                        if docker exec "$name" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"; then exit 0; fi
                        sleep 2
                    done
                    exit 1
                '''
            }
        }
    }
}
