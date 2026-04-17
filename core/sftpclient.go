package core

import (
	"io"
	"mime/multipart"

	"github.com/pkg/sftp"
)

func (sclient *SSHClient) CreateSftp() error {
	err := sclient.GenerateClient()
	if err != nil {
		return err
	}
	client, err := sftp.NewClient(sclient.Client)
	if err != nil {
		return err
	}
	sclient.Sftp = client
	return nil
}

func (sclient *SSHClient) Mkdirs(path string) error {
	return sclient.Sftp.MkdirAll(path)
}

func (sclient *SSHClient) Download(srcPath string) (*sftp.File, error) {
	return sclient.Sftp.Open(srcPath)
}

func (sclient *SSHClient) Upload(file multipart.File, id, dstPath string) error {
	return UploadToSftp(sclient.Sftp, file, id, dstPath)
}

// UploadToSftp writes `file` to `dstPath` on the given SFTP client while
// tracking progress via the shared WcList keyed by `id`.
func UploadToSftp(s *sftp.Client, file multipart.File, id, dstPath string) error {
	dstFile, err := s.Create(dstPath)
	if err != nil {
		return err
	}
	defer dstFile.Close()
	wc := &WriteCounter{Id: id}
	AddWriteCounter(wc)
	defer RemoveWriteCounter(id)
	_, err = io.Copy(dstFile, io.TeeReader(file, wc))
	return err
}
