Weslei Nascimento Andrade
Analista de Cibersegurança · SOC N1
Brasília, DF · Brasil
Investigo alertas de identidade, endpoints e rede com Microsoft Sentinel, Defender XDR e KQL. Na triagem, procuro responder a três perguntas. O que aconteceu? Qual foi a ação do controle de segurança? Que risco ainda precisa ser investigado?
Minha experiência com operações começou nas telecomunicações. Depois de mais de 14 anos na Telefônica Brasil, levei para o SOC a prática de acompanhar incidentes, cumprir prazos e deixar um registro claro para quem assume o próximo turno.
Experiência profissional
Blue Eye Cyber Security / Guardeon
Analista de Cibersegurança · SOC N1 | set. 2026 – atual
Monitoro alertas em uma operação 24×7 e priorizo a investigação conforme a severidade, o ativo envolvido e o risco.
Uso KQL para correlacionar eventos de autenticação, execução de processos e indicadores de comprometimento. Em endpoints, verifico o caminho do executável, o hash e a assinatura digital quando disponíveis.
Em alertas do AWS WAF, comparo origem, rota, método HTTP, regra acionada e ação efetiva para identificar quais requisições exigem análise adicional.
Registro as evidências no ITSM, acompanho os SLAs e encaminho ao N2 os casos que exigem investigação adicional, com as verificações realizadas e as questões em aberto.
Telefônica Brasil · Vivo
Assistente Técnico | ago. 2011 – 2026
Atendi clientes corporativos e residenciais e acompanhei incidentes e ordens de serviço. Participei de melhorias de processo que contribuíram para uma redução de 15% nas falhas operacionais. Em agosto de 2022, recebi o reconhecimento de Funcionário do Mês.
Certificações e formação
Credencial
Instituição
Security Operations Analyst Associate (SC-200)
Microsoft
Security+ (SY0-701)
CompTIA
Fortinet Certified Associate in Cybersecurity
Fortinet
Cybersecurity Professional Certificate
Google
Análise e Desenvolvimento de Sistemas · Universidade Católica de Brasília
Prática em laboratório · LetsDefend SOC Analyst, TryHackMe SOC Level 1 e Splunk SOC Simulator. Exercícios de análise de phishing, correlação de logs e mapeamento de técnicas no MITRE ATT&CK.
Como investigo um alerta
Exemplo em KQL · Tráfego web
Uma origem gerou vários alertas na mesma rota. Alguma requisição foi permitida? A consulta abaixo usa dados fictícios e pode ser executada sem acesso a logs corporativos.
let eventos = datatable(Hora:datetime, Origem:string, Rota:string, Metodo:string, Acao:string)
[
    datetime(2026-10-01 10:01:00), "192.0.2.10", "/login", "POST", "BLOCK",
    datetime(2026-10-01 10:02:00), "192.0.2.10", "/login", "POST", "BLOCK",
    datetime(2026-10-01 10:03:00), "192.0.2.10", "/login", "POST", "ALLOW"
];
eventos
| summarize Bloqueadas = countif(Acao == "BLOCK"),
            Permitidas = countif(Acao == "ALLOW"),
            UltimaPermissao = maxif(Hora, Acao == "ALLOW")
    by Origem, Rota, Metodo
| where Permitidas > 0
Leitura do resultado — O WAF bloqueou duas requisições e permitiu uma às 10h03. Para verificar se houve autenticação bem-sucedida, eu correlacionaria esse horário com os registros da aplicação e do provedor de identidade.
English
Tier 1 SOC Analyst · Brasília, Brazil
At Blue Eye Cyber Security / Guardeon (September 2026 – present), I investigate identity, endpoint and network alerts in a 24/7 SOC. I use Microsoft Sentinel, Defender XDR and KQL to correlate events, verify what security controls actually blocked and document outstanding risks for Tier 2 analysts.
Before moving into cybersecurity, I spent more than 14 years at Telefônica Brasil supporting residential and enterprise customers. I contributed to process improvements that reduced operational errors by 15%.
Education · Systems Analysis and Development, Universidade Católica de Brasília
Credentials · Microsoft Security Operations Analyst Associate (SC-200), CompTIA Security+, Fortinet Certified Associate in Cybersecurity and Google Cybersecurity Professional Certificate.
KQL case study · In the example above, two requests were blocked and one was allowed. I would check application and identity logs to determine whether the permitted request led to a successful sign-in.
Connect on LinkedIn
