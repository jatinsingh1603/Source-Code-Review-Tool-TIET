<?php

namespace App\Controller;

use App\Repository\InvoiceRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Process\Process;
use Symfony\Component\Routing\Attribute\Route;

final class InvoiceController extends BaseController
{
    public function __construct(private readonly InvoiceRepository $invoices)
    {
    }

    #[Route('/invoices/{owner}/{year}', name: 'invoices')]
    public function list(string $owner, int $year): Response
    {
        return $this->json($this->invoices->of($owner, $year));
    }

    #[Route('/pdf', methods: ['POST'])]
    public function pdf(Request $request): Response
    {
        $name = $request->request->get('name');
        Process::fromShellCommandline('wkhtmltopdf ' . $name); // taint: http_param.shell
        new Process(['wkhtmltopdf', $name]);
        new Process(['sh', '-c', $request->query->get('command')]); // taint: http_param.shell
        if ($request->query->getInt('page') > 3) {
            return new Response('<p>' . htmlspecialchars($name) . '</p>');
        }
        if ($request->isMethod('POST')) {
            return new Response('<p>' . $name . '</p>'); // taint: http_param.html
        }
        return $this->redirect($request->headers->get('referer')); // taint: http_header.redirect
    }

    #[Route('/file')]
    public function file(Request $request): Response
    {
        return new Response(file_get_contents('/srv/' . basename($request->query->get('f'))));
    }
}
