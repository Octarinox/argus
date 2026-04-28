

export default function TestManager() {
  return (
    <div className="panel">
      <div className="panel-header">
        <h1>Test Manager</h1>
        <p>Centralized QA hub · Test suites · Execution · Mock server</p>
      </div>
      <div className="panel-body">

        <div className="coming-soon-hero">
          <div className="csh-eye">⊞</div>
          <div className="csh-title">Test Manager</div>
          <div className="csh-sub">Full test management hub — coming in the next release</div>
          <div className="csh-version">v6.0.0</div>
        </div>

        <div className="coming-soon-box">
          <div className="cs-title">🔜 What's Coming</div>
          <div className="cs-grid">
            {[
              ["⬡","Test Case Management","Create, group, and store test cases with steps, expected results, and tags"],
              ["▶","Execution Dashboard","One-click run: functional tests + OWASP DAST scan + dependency audit simultaneously"],
              ["🌐","Visual Recorder","Record browser interactions and auto-generate Playwright test scripts"],
              ["🤖","Self-Healing Tests","AI detects changed selectors and auto-updates tests without manual intervention"],
              ["🔗","Git Integration","Connect GitHub/GitLab — auto-run test suite on every push or pull request"],
              ["◎","Mock Server","HTTP mock server for testing when backend is not ready — define routes in UI"],
              ["📄","3-Tier Reports","Executive summary + Technical breakdown + Security insights in one PDF"],
              ["🌍","Multi-Browser","Run tests in Chrome, Firefox, Safari, and mobile resolutions with one click"],
              ["📊","Environment Manager","Switch between dev/staging/prod configs instantly"],
              ["🔔","CI/CD Integration","GitHub Actions, GitLab CI, Jenkins webhooks out of the box"],
              ["🎯","Coverage Tracking","Track which endpoints and features are covered by tests"],
              ["🤝","Team Collaboration","Share test suites, assign test cases, review results together"],
            ].map(([icon,title,desc])=>(
              <div key={String(title)} className="cs-card">
                <span className="cs-icon">{icon}</span>
                <div className="cs-card-title">{title}</div>
                <div className="cs-card-desc">{desc}</div>
                <span className="cs-badge">Coming Soon</span>
              </div>
            ))}
          </div>
        </div>

        <div className="info-box" style={{textAlign:"center"}}>
          In the meantime, use the <strong>Terminal tab</strong> to run:
          <code style={{display:"block",marginTop:8,color:"var(--p)"}}>{"argus suite create \"My Suite\" --target https://example.com"}</code>
          <code style={{display:"block",marginTop:4,color:"var(--p)"}}>{"argus suite run <id> --target https://example.com"}</code>
        </div>

      </div>
    </div>
  );
}
