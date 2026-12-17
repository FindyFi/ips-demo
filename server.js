import  express from "express";
import { agent } from './agent.js'
import { claimValuesFromBundle } from './ips.js'
import { randomBytes } from 'node:crypto';

const config = {
  "server_host": process.env.IPS_ISSUER_HOST || '',
  "server_port": process.env.IPS_ISSUER_PORT || 4773,
  // address to listen on; the public hostname above is only for redirect URLs
  "listen_host": process.env.IPS_SERVER_HOST || 'localhost',
  "client_id": process.env.EPIC_CLIENT_ID || '',
  "client_secret": process.env.EPIC_CLIENT_SECRET || '',
  "epic_token_endpoint": process.env.EPIC_TOKEN_ENDPOINT || '',
  "epic_oauth_endpoint": process.env.EPIC_OAUTH_ENDPOINT || '',
  "epic_api_endpoint": process.env.EPIC_API_ENDPOINT || '',
}

const app = express();
app.use(express.json({ limit: '1024mb' }))
app.use(express.static('public'))

app.post('/issue', async (req, res) => {
  if (!req.body?.content) {
    res.status(400).json({ error: 'Missing required content' })
    return false
  }
  let content
  try {
    content = JSON.parse(req.body.content)
  } catch {
    res.status(400).json({ error: 'Invalid IPS bundle: content is not valid JSON' })
    return false
  }
  const values = claimValuesFromBundle(content)
  const claims = agent.schemas.credential.claims
  const missing = claims.filter((claim) => claim.required && !values[claim.key]).map((claim) => claim.key)
  if (missing.length > 0) {
    res.status(400).json({ error: `The patient summary has no value for the required claims ${missing.join(', ')}` })
    return false
  }
  const credentialParams = {
    credentialSchemaId: agent.schemas.credential.id,
    issuer: agent.dids[0].id,
    issuerKey: agent.dids[0].keyId,
    protocol: req.body.protocol || 'OPENID4VCI_FINAL1',
    claimValues: claims
      .filter((claim) => values[claim.key])
      .map((claim) => ({ claimId: claim.id, value: values[claim.key], path: claim.key }))
  }
  // console.log(JSON.stringify(credentialParams, null, 2))
  // issueCredential() throws if creating the credential fails
  const offer = await agent.issueCredential(credentialParams).catch((error) => {
    console.error(error.message)
    return false
  })
  if (offer) {
    res.json(offer)
    return true
  }
  res.status(500).json({ error: 'Failed to create credential offer' })
})

app.post('/verify', async (req, res) => {
  const proofParams = {
    proofSchemaId: agent.schemas.proof.id,
    verifier: agent.dids[0].id,
    protocol: req.body.protocol || 'OPENID4VP_FINAL1'
  }
  // requestCredential() throws if creating or sharing the proof request fails
  const request = await agent.requestCredential(proofParams).catch((error) => {
    console.error(error.message)
    return false
  })
  if (request) {
    res.json(request)
    return true
  }
  res.status(500).json({ error: 'Failed to create credential request' })
})

app.get('/status/:id', async (req, res) => {
  const status = await agent.getStatus(req.params.id)
  if (status) {
    res.json(status)
    return true
  }
  res.status(500).json({ error: `Failed to check status for ${req.params.id}` })
})

app.get('/epicurl', async (req, res) => {
  if (!config.epic_oauth_endpoint || !config.client_id || !config.epic_api_endpoint) {
    res.status(500).json({ error: 'Epic configuration is missing' })
    return false
  }
  const params = {
    response_type: 'code',
    client_id: config.client_id,
    redirect_uri: `https://${config.server_host}/authcallback`,
    state: randomBytes(16).toString('hex'),
    // scope: 'patient/*.read openid fhirUser profile',
    scope: 'openid',
    aud: config.epic_api_endpoint,
  }
  const request = new URL(config.epic_oauth_endpoint)
  request.search = new URLSearchParams(params).toString()
  res.json({ url: request.toString() })
  return true
})

app.get('/authcallback', async (req, res) => {
  if (req.query.code) {
    const params = {
     grant_type: 'authorization_code',
      code: req.query.code,
      redirect_uri: `https://${config.server_host}/authcallback`,
      client_id: config.client_id
    }
    const result = await fetch(config.epic_token_endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams(params)
    })
    if (!result.ok) {
      console.error(`HTTP error! status: ${result.status}`)
      console.log(await result.text())
      console.log(JSON.stringify(params, null, 2))
      res.status(500).json({ error: 'Failed to obtain Epic access token' })
      return false
    }
    const tokenResponse = await result.json()
    const patient = tokenResponse['__epic.dstu2.patient'] || tokenResponse.patient
    const access_token = tokenResponse.access_token
    if (!access_token || !patient) {
      res.status(500).send('Authorization failed!')
      return false
    }
    const ipsUrl = config.epic_api_endpoint + '/FHIR/R4/Patient/' +
      encodeURIComponent(patient) +
      '/$summary?profile=' +
      encodeURIComponent('http://hl7.org/fhir/uv/ips/StructureDefinition/Composition-uv-ips')
    const fhirResult = await fetch(ipsUrl, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${access_token}`,
        'Accept': 'application/fhir+json'
      }
    })
    if (!fhirResult.ok) {
      console.error(`HTTP error! status: ${fhirResult.status}`)
      console.log(await fhirResult.text())
      res.status(500).send('Failed to obtain patient data from Epic!')
      return false
    }
    const patientData = await fhirResult.json()
    const html = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8">
    <title>IPS Demo - Epic Patient Data</title>
    <link rel="icon" href="favicon.png">
    <script>
      const patientData = ${JSON.stringify(patientData, null, 2)};
      window.opener.postMessage(patientData, '*');
      window.close();
    </script>
  </head>
  <body>
    <pre>${JSON.stringify(patientData, null, 2)}</pre>
  </body>
</html>`
    res.send(html)
    return true
  }
})

app.listen(config.server_port, config.listen_host, () => {
  console.log(`Server is running on http://${config.listen_host}:${config.server_port}`)
})
