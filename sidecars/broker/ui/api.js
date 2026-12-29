export function createToastController(toastBanner) {
  let timer = null;
  return function showToast(msg, isError = false) {
    toastBanner.textContent = msg;
    toastBanner.classList.toggle('error', isError);
    toastBanner.classList.remove('hidden');
    clearTimeout(timer);
    timer = setTimeout(() => toastBanner.classList.add('hidden'), 3500);
  };
}
