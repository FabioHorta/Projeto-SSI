/** The same immutable upload is resubmitted while its per-file KMS key is provisioned. */
export async function uploadUntilActive(submit, {
    onPending = () => {}, wait = () => new Promise(resolve => setTimeout(resolve, 2000))
} = {}) {
    for (let attempt = 0; attempt < 15; attempt++) {
        const result = await submit()
        if (result.status === 200 || result.status === 201) return result
        if (result.status !== 202) throw new Error(`Unexpected upload status (${result.status}).`)
        onPending()
        if (attempt < 14) await wait()
    }
    throw new Error('Upload still pending. Refresh the file list later to check activation.')
}
