// Maps an IPS document Bundle to the claims of the Patient Summary VCT
// (https://ips.digicredential.eu/credentials/1.0.0/PatientSummary.json).
// Every value is a string; claims with no value in the Bundle are left out.

export function claimValuesFromBundle(bundle) {
  const values = { fullData: JSON.stringify(bundle) }
  const comp = bundle?.entry?.find((entry) => entry?.resource?.resourceType === 'Composition')?.resource
  if (!comp) {
    return values
  }

  // R4 has at most one subject and identifier; R5 allows several of each.
  const patient = resolveReference(bundle, [comp.subject].flat().at(0))
  if (patient) {
    values.subject = JSON.stringify(patient)
    Object.assign(values, nameClaims(patient))
    if (patient.birthDate) {
      values.birthdate = patient.birthDate
    }
  }

  if (comp.title) {
    values.title = comp.title
  }
  if (comp.date) {
    values.date = comp.date
  }
  const identifier = [comp.identifier].flat().at(0)
  if (identifier?.value) {
    values.identifier = identifier.value
  }
  const authors = (comp.author || [])
    .map((ref) => displayName(resolveReference(bundle, ref)) || ref?.display)
    .filter(Boolean)
  if (authors.length > 0) {
    values.author = authors.join('; ')
  }
  // Composition.event.code is a list of CodeableConcepts.
  const events = (comp.event || [])
    .flatMap((event) => [event.code || []].flat())
    .map((concept) => concept?.text || concept?.coding?.at(0)?.display || concept?.coding?.at(0)?.code)
    .filter(Boolean)
  if (events.length > 0) {
    values.event = events.join('; ')
  }
  if (comp.text?.div) {
    values.text = htmlToText(comp.text.div)
  }

  // Each section is a claim named by its LOINC code.
  for (const section of comp.section || []) {
    const code = section?.code?.coding?.at(0)?.code
    if (code && section.text?.div) {
      values[code] = htmlToText(section.text.div)
    }
  }
  return values
}

// Finds the resource a Reference points to within the Bundle. An absolute
// reference (urn:uuid:… or a URL) matches an entry's fullUrl; a relative one
// (Patient/123) matches the resource type and id.
export function resolveReference(bundle, ref) {
  const target = ref?.reference
  if (!target) {
    return undefined
  }
  const entries = bundle?.entry || []
  const exact = entries.find((entry) => entry.fullUrl === target)
  if (exact) {
    return exact.resource
  }
  const relative = target.match(/^([A-Za-z]+)\/([A-Za-z0-9\-.]{1,64})$/)
  if (relative) {
    const [, type, id] = relative
    return entries.find((entry) => entry.resource?.resourceType === type && entry.resource?.id === id)?.resource
  }
  return undefined
}

// The patient's name as the OpenID Connect claims name, given_name and family_name.
function nameClaims(patient) {
  const names = patient.name || []
  const human = names.find((n) => n.use === 'official') || names.find((n) => n.use !== 'old') || names.at(0)
  if (!human) {
    return {}
  }
  const claims = {}
  const given = (human.given || []).join(' ')
  if (given) {
    claims.given_name = given
  }
  if (human.family) {
    claims.family_name = human.family
  }
  const full = human.text || [...(human.prefix || []), given, human.family, ...(human.suffix || [])].filter(Boolean).join(' ')
  if (full) {
    claims.name = full
  }
  return claims
}

// A readable name for an author: a person as "Family, Given", an organization by its name.
function displayName(resource) {
  if (!resource) {
    return ''
  }
  if (typeof resource.name === 'string') {
    return resource.name
  }
  const human = resource.name?.at?.(0)
  if (human) {
    return [human.family, (human.given || []).join(' ')].filter(Boolean).join(', ')
  }
  return resource.deviceName?.at(0)?.name || ''
}

export function htmlToText(html) {
  let text = ''

  const lis = html.match(/<li[\s\S]*?<\/li>/gi)
  if (lis) {
    for (const li of lis) {
      const liText = li.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
      html = html.replace(li, liText)
    }
  }

  const tables = html.match(/<table[\s\S]*?<\/table>/gi)
  if (tables) {
    for (const table of tables) {
      const headers = []
      const ths = table.match(/<th[\s\S]*?<\/th>/gi)
      if (ths) {
        for (const header of ths) {
          const headerText = htmlToText(header).replaceAll('\n', ' ').replace(/\s+/g, ' ').trim()
          headers.push(headerText)
        }
      }
      const rows = table.match(/<tr[\s\S]*?<\/tr>/gi)
      if (rows) {
        for (const row of rows) {
          const tds = row.match(/<td[\s\S]*?<\/td>/gi)
          if (tds && tds.length == headers.length) {
            for (let i = 0; i < tds.length; i++) {
              const cellText = htmlToText(tds[i]).replaceAll('\n', ' ').replace(/\s+/g, ' ').trim()
              text += `${headers[i]}: ${cellText}\n`
            }
            text += '\n'
          }
        }
      }
      html = html.replace(table, '')
    }
  }
  text += '\n' + html.replace(/<[^>]+>/g, '\n')
  return text.replace(/\r+/g, '').replace(/[\s]*\n[\n\s]*/g, '\n').replace(/^\n/g, '').trim()
}
