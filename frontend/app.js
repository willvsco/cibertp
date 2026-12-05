const analyzeBtn = document.getElementById('analyzeBtn');

analyzeBtn.addEventListener('click', async () => {

    const code = document.getElementById('codeInput').value;
    const file = document.getElementById('fileInput').files[0];

    const formData = new FormData();

    if(file){
        formData.append('file', file);
    }

    formData.append('code', code);

    try{

        const response = await fetch(
            'http://127.0.0.1:5000/analyze',
            {
                method:'POST',
                body:formData
            }
        );

        const data = await response.json();

        displayResults(data);

    }catch(error){

        console.error(error);

        document.getElementById('results').innerHTML=`
            <div class="result-card high">
                <h3>Erro</h3>
                <p>Não foi possível conectar com a API.</p>
            </div>
        `;
    }

});

function displayResults(data){

    const resultsDiv = document.getElementById('results');

    resultsDiv.innerHTML = '';

    if(!data.findings || data.findings.length === 0){

        resultsDiv.innerHTML = `
            <div class="result-card low">
                <h3>✅ Nenhum problema encontrado</h3>
            </div>
        `;

        return;
    }

    data.findings.forEach(item => {

        const severity =
            item.risk.toLowerCase() === 'alto'
                ? 'high'
                : item.risk.toLowerCase() === 'médio'
                ? 'medium'
                : 'low';

        resultsDiv.innerHTML += `
            <div class="result-card ${severity}">
                <h3>${item.title}</h3>

                <p><strong>Risco:</strong> ${item.risk}</p>

                <p><strong>Problema:</strong> ${item.problem}</p>

                <p><strong>Correção:</strong> ${item.fix}</p>
            </div>
        `;
    });

}