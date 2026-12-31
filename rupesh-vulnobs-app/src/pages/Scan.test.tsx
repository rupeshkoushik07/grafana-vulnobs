import React from 'react';
import { of } from 'rxjs';
import { fireEvent, render, screen } from '@testing-library/react';
import ScanPage from './Scan';

const fetchMock = jest.fn();

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({ fetch: fetchMock }),
  PluginPage: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

jest.mock('@grafana/ui', () => ({
  ...jest.requireActual('@grafana/ui'),
  // The real dropzone needs a file; the page only uses what it loaded.
  FileDropzone: ({ onLoad }: { onLoad: (content: string) => void }) => (
    <button type="button" onClick={() => onLoad('{}')}>
      upload
    </button>
  ),
}));

const report = {
  format: 'cyclonedx',
  image: 'payments-api',
  packagesScanned: 3,
  packagesQueried: 3,
  vulnerablePackages: 0,
  skippedOsPackages: 0,
  truncated: false,
};

describe('Pages/Scan', () => {
  beforeEach(() => jest.resetAllMocks());

  // Older backends answered "rows": null for a report without vulnerabilities.
  test.each([
    ['an empty list', []],
    ['null', null],
  ])('shows a report without vulnerabilities when rows is %s', async (_name, rows) => {
    fetchMock.mockReturnValue(of({ data: { ...report, rows } }));

    render(<ScanPage />);
    fireEvent.click(screen.getByRole('button', { name: 'upload' }));

    expect(await screen.findByText('Packages scanned')).toBeInTheDocument();
    expect(screen.getByText('Vulnerabilities')).toBeInTheDocument();
  });
});
