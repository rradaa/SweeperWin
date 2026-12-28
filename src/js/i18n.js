// Lightweight TR / EN localization dictionary

const DICT = {
  tr: {
    nav: {
      dashboard: 'Ana Panel',
      programs: 'Programlar',
      shredder: 'Güvenli Parçalayıcı',
      tools: 'Araçlar',
      scheduler: 'Zamanlayıcı',
      reports: 'Raporlar & Geçmiş',
      backup: 'Yedekleme & Kurtarma',
      settings: 'Ayarlar',
    },
    common: {
      loading: 'Yükleniyor...',
      close: 'Kapat',
      cancel: 'İptal',
      confirm: 'Onayla',
      empty: 'Kayıt bulunamadı',
      success: 'Başarılı',
      error: 'Hata',
    },
  },
  en: {
    nav: {
      dashboard: 'Dashboard',
      programs: 'Programs',
      shredder: 'Secure Shredder',
      tools: 'Tools',
      scheduler: 'Scheduler',
      reports: 'Reports & History',
      backup: 'Backup & Recovery',
      settings: 'Settings',
    },
    common: {
      loading: 'Loading...',
      close: 'Close',
      cancel: 'Cancel',
      confirm: 'Confirm',
      empty: 'No items found',
      success: 'Success',
      error: 'Error',
    },
  },
};

export function resolveLang(pref) {
  if (pref === 'en') return 'en';
  if (pref === 'tr') return 'tr';
  const nav = (navigator.language || 'tr').toLowerCase();
  return nav.startsWith('en') ? 'en' : 'tr';
}

export function getDict(lang) {
  return DICT[lang === 'en' ? 'en' : 'tr'];
}
