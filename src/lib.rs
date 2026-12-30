//! Linux admission transport. The host supplies a protected socket directory.
use ring::signature::Ed25519KeyPair;
use std::{
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};
pub fn peer(s: &UnixStream) -> io::Result<u32> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes into a correctly sized buffer on success.
    unsafe {
        if libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut size,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if size as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::other("short credential"));
        }
        Ok(cred.assume_init().uid)
    }
}
pub fn frame(mut r: impl Read) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    r.read_exact(&mut prefix)?;
    let n = u32::from_be_bytes(prefix) as usize;
    if !(1..=16384).contains(&n) {
        return Err(io::Error::other("invalid length"));
    }
    let mut buf = vec![0; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}
pub fn serve(
    mut stream: UnixStream,
    key: &Ed25519KeyPair,
    authorize: impl Fn(u32, &str, u64) -> Option<u64>,
) -> io::Result<()> {
    let uid = peer(&stream)?;
    let start = Instant::now();
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let bytes = frame(Deadline(&stream, start))?;
    let req =
        atto_tenant_policy::parse(&bytes).ok_or_else(|| io::Error::other("invalid challenge"))?;
    let lifetime = Duration::from_nanos(req.nanos);
    // The signed fingerprint always binds the original duration. Require the
    // full budget once, then check only the outstanding time on this stream.
    let version =
        authorize(uid, &req.fingerprint, req.nanos).ok_or_else(|| io::Error::other("denied"))?;
    let current = || {
        let remaining = outstanding(lifetime, start.elapsed())?;
        let epoch = authorize(uid, &req.fingerprint, remaining)?;
        (start.elapsed() < lifetime).then_some(epoch)
    };
    let sig = key.sign(&bytes);
    if start.elapsed() >= lifetime || current() != Some(version) {
        return Err(io::Error::other("stale"));
    }
    stream.write_all(sig.as_ref())?;
    stream.set_read_timeout(Some(Duration::from_millis(50)))?;
    while start.elapsed() < lifetime && current() == Some(version) {
        match stream.read(&mut [0]) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            _ => break,
        }
    }
    Ok(()) // Closing the connection invalidates the Java grant.
}
struct Deadline<'a>(&'a UnixStream, Instant);
impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = Duration::from_secs(2)
            .checked_sub(self.1.elapsed())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "frame deadline"))?;
        self.0.set_read_timeout(Some(left))?;
        self.0.read(buf)
    }
}

fn outstanding(lifetime: Duration, elapsed: Duration) -> Option<u64> {
    let left = lifetime.checked_sub(elapsed)?;
    if left.is_zero() {
        return None;
    }
    left.as_nanos().try_into().ok()
}

#[test]
fn revalidation_never_renews_or_extends_a_grant() {
    let budget = Duration::from_nanos(100);
    assert_eq!(outstanding(budget, Duration::ZERO), Some(100));
    assert_eq!(outstanding(budget, Duration::from_nanos(99)), Some(1));
    assert_eq!(outstanding(budget, budget), None);
    assert_eq!(outstanding(budget, Duration::MAX), None);
}
