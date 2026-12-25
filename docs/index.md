---
hide:
  - navigation
  - toc
  - path
---

<div class="os-landing">
  <section class="os-hero">
    <div class="os-hero__grid" aria-hidden="true"></div>
    <div class="os-wrap os-hero__inner">
      <div class="os-hero__copy">
        <p class="os-eyebrow"><span class="os-dot"></span> Open source S3-compatible object storage</p>
        <h1>S3-COMPATIBLE.<br>RESILIENT.<br><span class="os-accent">OPEN SOURCE.</span></h1>
        <p class="os-lede">OpenStor is a focused object storage server for teams that want S3 semantics without giving up control of their data. Erasure coding, local encryption, native IAM, lifecycle, replication, and multi-pool scale in one self-hosted binary.</p>
        <div class="os-actions">
          <a class="os-button os-button--primary" href="docker/">Get started <span aria-hidden="true">→</span></a>
          <a class="os-button os-button--ghost" href="https://github.com/openstor/openstor"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path fill="currentColor" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.5 7.5 0 0 1 2-.27c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg> GitHub</a>
          <a class="os-button os-button--quiet" href="documentation/">Documentation</a>
        </div>
        <dl class="os-stats">
          <div><dt>S3 API</dt><dd>SigV4 · conditional writes · multipart</dd></div>
          <div><dt>Storage</dt><dd>FS · single-node erasure · distributed pools</dd></div>
          <div><dt>Security</dt><dd>Local SSE-S3/SSE-C · IAM · STS</dd></div>
        </dl>
      </div>
      <div class="os-hero__panel">
        <div class="os-terminal">
          <div class="os-terminal__bar"><span></span><span></span><span></span><span class="os-terminal__title">quickstart.sh</span></div>
          <pre><code><span class="os-prompt">$</span> docker run -d --name openstor \
  -p 9000:9000 -p 9001:9001 \
  -v openstor-data:/data \
  -e OPENSTOR_ROOT_USER=admin \
  -e OPENSTOR_ROOT_PASSWORD=change-me \
  ghcr.io/openstor/openstor:<span class="os-cmd">canary</span>

<span class="os-prompt">$</span> openstor-cli alias set local \
  http://127.0.0.1:9000 admin change-me

<span class="os-prompt">$</span> openstor-cli mb local/archive
<span class="os-ok">Bucket created successfully</span></code></pre>
          <button class="os-copy" type="button" data-copy="docker run -d --name openstor -p 9000:9000 -p 9001:9001 -v openstor-data:/data -e OPENSTOR_ROOT_USER=admin -e OPENSTOR_ROOT_PASSWORD=change-me ghcr.io/openstor/openstor:canary">Copy</button>
        </div>
        <div class="os-panel-badge"><span class="os-pulse"></span> Multi-arch images · linux/amd64 + linux/arm64</div>
      </div>
    </div>
  </section>

  <section class="os-trust">
    <div class="os-wrap os-trust__inner">
      <span>Built for self-hosted object storage</span>
      <ul>
        <li>Apache-2.0</li>
        <li>OpenStor CLI + Console</li>
        <li>Go SDK v8</li>
        <li>rclone compatible</li>
        <li>Docker &amp; Compose</li>
      </ul>
    </div>
  </section>

  <section class="os-section">
    <div class="os-wrap">
      <div class="os-section__head">
        <p class="os-kicker">Why OpenStor</p>
        <h2>Object storage without the operational drag.</h2>
        <p>One binary and one clear capability model: filesystem for simple nodes, erasure coding for resilient single-node or multi-node pools, and a standard S3 API for every client you already use.</p>
      </div>
      <div class="os-features">
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3v10c0 1.7-3.6 3-8 3s-8-1.3-8-3V7Zm2 5c1.5 1 3.6 1.5 6 1.5s4.5-.5 6-1.5M6 7c1.5 1 3.6 1.5 6 1.5S16.5 8 18 7M6 17c1.5 1 3.6 1.5 6 1.5s4.5-.5 6-1.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg></div>
          <h3>Erasure coding &amp; bitrot protection</h3>
          <p>Reed–Solomon erasure sets with HighwayHash checksums protect objects against drive and node failures. FS, single-pool erasure, and distributed multi-pool topologies share one capability model.</p>
          <a href="erasure/">Explore storage architecture →</a>
        </article>
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 4.5 6v5.6c0 4.4 3 7.7 7.5 9.4 4.5-1.7 7.5-5 7.5-9.4V6L12 3Zm0 5v8m-3-5.5h6" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
          <h3>Security by default</h3>
          <p>SigV4 authentication, bucket policies, native IAM users and service accounts, temporary STS credentials, and local SSE-S3/SSE-C encryption keep control inside your deployment.</p>
          <a href="security/">Review security capabilities →</a>
        </article>
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 18V9m5 9V5m5 13v-7m5 7V3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><path d="M3 20h18" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></div>
          <h3>Operations built in</h3>
          <p>Prometheus metrics, health probes, structured logging, distributed tracing, quotas, throttling, and lifecycle rules are part of the server—not bolted-on sidecars.</p>
          <a href="metrics/">See operations docs →</a>
        </article>
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 7h14M5 12h14M5 17h8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="17" cy="17" r="2.2" fill="none" stroke="currentColor" stroke-width="1.8"/></svg></div>
          <h3>Data workflows that fit S3</h3>
          <p>Versioning, Object Lock retention, lifecycle transitions, bucket replication, compression, Webhook notifications, and multipart uploads cover production data flows.</p>
          <a href="bucket/lifecycle/">Lifecycle &amp; replication →</a>
        </article>
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="4.5" width="17" height="15" rx="2.5" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="m8 10 2.2 2.2L8 14.4m4.5 0H16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
          <h3>CLI, Console &amp; SDK</h3>
          <p>Manage buckets, IAM, replication, and diagnostics from OpenStor CLI; browse and operate objects in OpenStor Console; integrate applications with the Go SDK v8 and rclone.</p>
          <a href="https://github.com/openstor/openstor-cli">OpenStor CLI repository →</a>
        </article>
        <article class="os-card">
          <div class="os-card__icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v4m0 10v4M3 12h4m10 0h4M5.6 5.6l2.8 2.8m7.2 7.2 2.8 2.8m0-12.8-2.8 2.8m-7.2 7.2-2.8 2.8" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="12" r="3" fill="none" stroke="currentColor" stroke-width="1.7"/></svg></div>
          <h3>Open source, openly developed</h3>
          <p>OpenStor is Apache-2.0 licensed with preserved upstream attribution and independent modules for hashing, checksums, and streaming encryption under the OpenStor organization.</p>
          <a href="https://github.com/openstor">Meet the OpenStor projects →</a>
        </article>
      </div>
    </div>
  </section>

  <section class="os-section os-section--split">
    <div class="os-wrap os-split">
      <div class="os-split__copy">
        <p class="os-kicker">Architecture</p>
        <h2>From one directory to a distributed erasure cluster.</h2>
        <p>Start with a filesystem backend on a laptop or a single server. When resilience matters, move to erasure-coded pools across drives or nodes—without changing the S3 API your applications use.</p>
        <ul class="os-checks">
          <li><span>01</span><div><strong>Simple local mode</strong> A single filesystem path for development, CI, and edge deployments.</div></li>
          <li><span>02</span><div><strong>Single-node erasure</strong> Multiple local drives protected by Reed–Solomon parity and bitrot hashes.</div></li>
          <li><span>03</span><div><strong>Distributed erasure</strong> Multiple nodes and server pools with peer RPC, distributed locks, and healing.</div></li>
        </ul>
        <a class="os-textlink" href="distributed/">Read the distributed deployment guide →</a>
      </div>
      <figure class="os-diagram">
        <img src="screenshots/openstor-distributed-architecture.svg" alt="OpenStor distributed erasure architecture" loading="lazy">
      </figure>
    </div>
  </section>

  <section class="os-section">
    <div class="os-wrap">
      <div class="os-section__head os-section__head--left">
        <p class="os-kicker">Projects</p>
        <h2>One server. A complete storage toolkit.</h2>
      </div>
      <div class="os-projects">
        <a class="os-project" href="https://github.com/openstor/openstor">
          <div class="os-project__top"><span class="os-tag">Server</span><span class="os-arrow">↗</span></div>
          <h3>openstor/openstor</h3>
          <p>S3-compatible object storage server, Admin API, erasure backend, IAM and lifecycle engine.</p>
          <code>ghcr.io/openstor/openstor</code>
        </a>
        <a class="os-project" href="https://github.com/openstor/openstor-cli">
          <div class="os-project__top"><span class="os-tag">Client</span><span class="os-arrow">↗</span></div>
          <h3>openstor/openstor-cli</h3>
          <p>OpenStor CLI and Console for S3 data operations, IAM, diagnostics, and administration.</p>
          <code>ghcr.io/openstor/openstor-cli</code>
        </a>
        <a class="os-project" href="https://github.com/openstor/openstor-sdk/tree/v8.0.1">
          <div class="os-project__top"><span class="os-tag">Go SDK</span><span class="os-arrow">↗</span></div>
          <h3>openstor/openstor-sdk</h3>
          <p>Idiomatic Go client for S3-compatible storage with streaming signatures, encryption helpers, and examples.</p>
          <code>github.com/openstor/openstor-sdk/v8 v8.0.1</code>
        </a>
        <a class="os-project" href="https://github.com/openstor/openstor-kits/tree/v1.0.0">
          <div class="os-project__top"><span class="os-tag">Libraries</span><span class="os-arrow">↗</span></div>
          <h3>openstor/openstor-kits</h3>
          <p>Five focused packages for high-performance hashing, checksums, and streaming encryption.</p>
          <code>github.com/openstor/openstor-kits v1.0.0</code>
        </a>
      </div>
    </div>
  </section>

  <section class="os-section os-section--cta">
    <div class="os-wrap os-cta">
      <div>
        <p class="os-kicker">Ready to try it?</p>
        <h2>Run OpenStor in minutes.</h2>
        <p>Pull the canary container or build from source, connect with OpenStor CLI, and start moving data through a standard S3 endpoint.</p>
      </div>
      <div class="os-cta__actions">
        <a class="os-button os-button--primary" href="docker/">Docker quickstart <span aria-hidden="true">→</span></a>
        <a class="os-button os-button--outline" href="https://github.com/openstor/openstor/releases">Releases</a>
      </div>
    </div>
  </section>
</div>
