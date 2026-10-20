//! NSD labelling of a local block device (§6.1).

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tess_format::label::{LABEL_SIZE, NsdLabel, label_offsets};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Write a fresh NSD label of `cluster` with id `nsd` to `dev`. Refuses to
/// overwrite a valid label unless `force`.
pub fn label(dev: &Path, cluster: [u8; 16], nsd: [u8; 16], force: bool) -> Res<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(dev)?;
    let size = f.seek(SeekFrom::End(0))?;
    let offs = label_offsets(size).map_err(|e| format!("{}: {e:?}", dev.display()))?;
    let mut a = [0u8; LABEL_SIZE];
    let mut b = [0u8; LABEL_SIZE];
    let [oa, ob] = offs;
    f.read_exact_at(&mut a, oa)?;
    f.read_exact_at(&mut b, ob)?;
    if let Ok((old, _)) = NsdLabel::choose(&a, &b)
        && !force
    {
        let used = if old.fs_id == [0; 16] {
            ""
        } else {
            ", in use by a file system"
        };
        return Err(format!(
            "{} already carries an NSD label{used} (use --force)",
            dev.display()
        )
        .into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let l = NsdLabel::new(nsd, cluster, size, 512, now)
        .map_err(|e| format!("{}: {e:?}", dev.display()))?;
    let bytes = l.encode_label().map_err(|e| format!("{e:?}"))?;
    for off in offs {
        f.write_all_at(&bytes, off)?;
    }
    f.sync_all()?;
    Ok(())
}

/// The label on `dev`.
pub fn read(dev: &Path) -> Res<NsdLabel> {
    let mut f = OpenOptions::new().read(true).open(dev)?;
    let size = f.seek(SeekFrom::End(0))?;
    let [oa, ob] = label_offsets(size).map_err(|e| format!("{}: {e:?}", dev.display()))?;
    let mut a = [0u8; LABEL_SIZE];
    let mut b = [0u8; LABEL_SIZE];
    f.read_exact_at(&mut a, oa)?;
    f.read_exact_at(&mut b, ob)?;
    let (l, _) =
        NsdLabel::choose(&a, &b).map_err(|e| format!("{}: no NSD label: {e:?}", dev.display()))?;
    Ok(l)
}
